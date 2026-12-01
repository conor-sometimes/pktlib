"""pktlib.audit and `pktlib audit`: problems are lines of text that know their devices."""

import subprocess
import sys

import pktlib
from pktlib import Problem, audit


def broken(net):
    net.pc("A", ip="10.0.0.5/24", gateway="10.0.0.1")
    net.pc("B", ip="10.0.0.5/24", gateway="10.0.0.1")
    return net


def test_a_problem_is_its_sentence_and_names_its_devices(net):
    found = audit(broken(net))
    dup = next(p for p in found if "on more than one port" in p)
    assert isinstance(dup, Problem) and isinstance(dup, str)
    assert dup == "10.0.0.5 is on more than one port: A.FastEthernet0, B.FastEthernet0"
    assert dup.devices == ("A", "B")


def test_cli_audit_exit_codes(tmp_path, net):
    clean, bad = tmp_path / "clean.pkt", tmp_path / "bad.pkt"
    pktlib.new(seed=1).save(clean)
    broken(net).save(bad)
    ok = subprocess.run([sys.executable, "-m", "pktlib", "audit", str(clean)], capture_output=True, text=True)
    assert ok.returncode == 0 and "nothing found" in ok.stdout
    run = subprocess.run([sys.executable, "-m", "pktlib", "audit", str(bad)], capture_output=True, text=True)
    assert run.returncode == 1 and "  x 10.0.0.5 is on more than one port" in run.stdout


def test_a_switch_only_lab_needs_no_gateway(net):
    """Found by the CCNA examples: a PC with no gateway was flagged even with no router to point at."""
    sw = net.switch("S")
    for i in (1, 2):
        net.pc(f"P{i}", ip=f"10.0.0.{i}/24")["fa0"].connect(sw[f"fa0/{i}"])
    assert audit(net) == []
    r = net.router("R", "2911")
    r["g0/0"].connect(sw["fa0/3"])
    r["g0/0"].address = "10.0.0.254/24"
    assert any("P1 has no default gateway" in p for p in audit(net))


def test_cli_audits_several_files(tmp_path, net):
    clean, bad = tmp_path / "clean.pkt", tmp_path / "bad.pkt"
    pktlib.new(seed=1).save(clean)
    broken(net).save(bad)
    run = subprocess.run(
        [sys.executable, "-m", "pktlib", "audit", str(clean), str(bad), str(tmp_path / "missing.pkt")],
        capture_output=True,
        text=True,
    )
    assert run.returncode == 1
    assert "nothing found" in run.stdout and "on more than one port" in run.stdout
    assert "1 of 3 files clean" in run.stdout and "missing.pkt" in run.stderr


def test_a_home_router_lan_address_is_a_gateway(net):
    """Found by the showcase examples: a PC pointed at a Linksys's 192.168.0.1 was flagged."""
    wrt = net.add_device("HOME", "Linksys-WRT300N")
    pc = net.pc("PC", ip="192.168.0.10/24", gateway="192.168.0.1")
    pc["fa0"].connect(wrt["Ethernet 1"])
    assert not any("gateway" in p for p in audit(net))


def test_network_and_broadcast_addresses_on_router_ports(net):
    """Packet Tracer 8.2 drops both when it loads the file (27 Oct 2026: a 2911 given
    10.0.0.0/24, and the CCNA ipv6 example's R3 given 10.0.23.3/30, came up with no
    address). A /31 has no network or broadcast address, so it's left alone."""
    r = net.router("R", "2911")
    r["g0/0"].address = "10.0.0.0/24"
    r["g0/1"].address = "10.0.23.3/30"
    r["g0/2"].address = "10.0.31.1/31"
    found = [p for p in audit(net) if "address of" in p]
    assert found == [
        "R.GigabitEthernet0/0: 10.0.0.0 is the network address of 10.0.0.0/24; "
        "Packet Tracer drops it, so the port has no address",
        "R.GigabitEthernet0/1: 10.0.23.3 is the broadcast address of 10.0.23.0/30; "
        "Packet Tracer drops it, so the port has no address",
    ]
    assert found[0].devices == ("R",)


def test_overlapping_subnets_on_one_router_are_flagged(net):
    """Check 6 (27 Oct 2026): 10.0.0.130/25 on g0/2 after 10.0.0.129/25 on g0/1
    became `no ip address` in Packet Tracer's re-save."""
    r = net.router("R1", "2911")
    r.config(
        "interface g0/1\n ip address 10.0.0.129 255.255.255.128\ninterface g0/2\n ip address 10.0.0.130 255.255.255.128"
    )
    found = [str(p) for p in pktlib.audit(net) if "overlaps" in str(p)]
    assert found == [
        "R1.GigabitEthernet0/2: 10.0.0.130/25 overlaps GigabitEthernet0/1's subnet; "
        "Packet Tracer drops it, so the port has no address"
    ]
    r.config("interface g0/2\n ip address 10.0.1.1 255.255.255.0")
    assert not [p for p in pktlib.audit(net) if "overlaps" in str(p)]


def test_a_vty_password_under_min_length_is_flagged():
    # 6 Nov 2026 on a 2901: gone after a reload (see test_iosconfig). The audit reads what's in the file.
    net = pktlib.new(seed=610)
    r = net.router("R1", "2901")
    r.running_config = [
        *r.running_config[:-1],
        "line vty 0 4",
        " password cisco",
        "security passwords min-length 10",
        "end",
    ]
    found = [p for p in pktlib.audit(net) if "min-length" in p]
    assert len(found) == 1 and found[0].devices == ("R1",)
    assert found[0].startswith("R1: `password cisco` under `line vty 0 4`")


def test_hardening_marking_points(net):
    """LAN Cybersecurity A2 (ATU, marked 1 Dec 2026): a file whose pings and SSH worked lost
    marks for a trunk port still carrying an access VLAN, trunk ports (shut ones too) without
    `switchport nonegotiate`, and VTY lines with no `transport input ssh`. The plain audit
    stays quiet about all three; hardening=True lists each."""
    sw = net.switch("S3")
    sw.config(
        [
            "interface FastEthernet0/1",
            " switchport access vlan 30",
            " switchport trunk native vlan 99",
            " switchport mode trunk",
            " switchport nonegotiate",
            "interface FastEthernet0/3",
            " sw mode tr",
            " shutdown",
            "interface FastEthernet0/4",
            " switchport mode trunk",
            " sw nonego",
            " shutdown",
            "interface FastEthernet0/6",
            " switchport access vlan 30",
            " switchport mode access",
        ]
    )
    r = net.router("R1", "2911")
    r.config(["hostname R1", "ip domain-name contoso.com", "line vty 0 4", " login local"])
    r.generate_rsa_key(1024)
    assert audit(net) == []
    found = audit(net, hardening=True)
    assert [p.devices for p in found] == [("S3",), ("S3",), ("R1",)]
    assert "S3.FastEthernet0/1 is a trunk but still has `switchport access vlan 30`" in found[0]
    assert found[1].startswith("S3.FastEthernet0/3 is a trunk without `switchport nonegotiate`")
    assert "shut down" in found[1]
    assert "`line vty 0 4` has no `transport input ssh`" in found[2]


def test_hardening_is_quiet_on_the_fixed_config(net):
    sw = net.switch("S3")
    sw.config(
        [
            "interface FastEthernet0/1",
            " switchport trunk native vlan 99",
            " switchport mode trunk",
            " switchport nonegotiate",
            "interface FastEthernet0/3",
            " sw mode tr",
            " sw nonego",
            " shutdown",
        ]
    )
    r = net.router("R1", "2911")
    r.config(["hostname R1", "ip domain-name contoso.com", "line vty 0 4", " login local", " transport input ssh"])
    r.generate_rsa_key(1024)
    assert audit(net, hardening=True) == []


def test_hardening_skips_vty_without_an_rsa_key(net):
    r = net.router("R", "2911")
    r.config(["line vty 0 4", " login"])
    assert audit(net, hardening=True) == []


def test_cli_audit_hardening(tmp_path, net):
    sw = net.switch("S")
    sw.config(["interface FastEthernet0/1", " switchport mode trunk"])
    f = tmp_path / "sw.pkt"
    net.save(f)
    plain = subprocess.run([sys.executable, "-m", "pktlib", "audit", str(f)], capture_output=True, text=True)
    assert plain.returncode == 0
    run = subprocess.run(
        [sys.executable, "-m", "pktlib", "audit", "--hardening", str(f)], capture_output=True, text=True
    )
    assert run.returncode == 1 and "without `switchport nonegotiate`" in run.stdout
