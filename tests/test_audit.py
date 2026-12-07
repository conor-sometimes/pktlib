"""pktlib.audit and `pktlib audit`: problems are lines of text that know their devices."""

import json
import subprocess
import sys

import pytest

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
    assert run.returncode == 1 and "error[PT0104]: an address on more than one port" in run.stdout
    plain = subprocess.run(
        [sys.executable, "-m", "pktlib", "audit", "--format", "plain", str(bad)], capture_output=True, text=True
    )
    assert plain.returncode == 1 and "  x 10.0.0.5 is on more than one port" in plain.stdout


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
    peer = net.switch("S4")
    for n in (1, 3, 4):
        sw[f"fa0/{n}"].connect(peer[f"fa0/{n}"])
    peer.config([f"interface FastEthernet0/{n}\n switchport mode trunk\n switchport nonegotiate" for n in (1, 3, 4)])
    peer.config(["interface FastEthernet0/1", " switchport trunk native vlan 99"])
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
    peer = net.switch("S4")
    for n in (1, 3):
        sw[f"fa0/{n}"].connect(peer[f"fa0/{n}"])
    peer.config([f"interface FastEthernet0/{n}\n switchport mode trunk\n switchport nonegotiate" for n in (1, 3)])
    peer.config(["interface FastEthernet0/1", " switchport trunk native vlan 99"])
    r = net.router("R1", "2911")
    r.config(["hostname R1", "ip domain-name contoso.com", "line vty 0 4", " login local", " transport input ssh"])
    r.generate_rsa_key(1024)
    assert audit(net, hardening=True) == []


def test_hardening_flags_a_trunk_with_no_cable(net):
    """NRS CA2 (ATU, marked Dec 2026): "Trunking partially correct: SW7 Gi0/2 configured as
    trunk", a port the topology leaves empty. Pings worked; the trunk was simply not needed.
    A cabled trunk with nonegotiate stays quiet; the uncabled one is named."""
    sw = net.switch("SW7")
    peer = net.switch("SW1")
    sw["g0/1"].connect(peer["g0/1"])
    trunk = " switchport mode trunk\n switchport nonegotiate"
    sw.config([f"interface GigabitEthernet0/1\n{trunk}", f"interface GigabitEthernet0/2\n{trunk}"])
    peer.config([f"interface GigabitEthernet0/1\n{trunk}"])
    assert audit(net) == []
    found = audit(net, hardening=True)
    assert [str(p) for p in found] == [
        "SW7.GigabitEthernet0/2 is a trunk but has no cable: an unused port should be an access port, shut down"
    ]
    assert found[0].code == "PT1205" and found[0].devices == ("SW7",)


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


# ---- network logic: two pieces of config that disagree (pktlib._netlogic) ----
# Each test starts from a working network and breaks one thing. The two base networks
# mirror the routing and the switching labs a first-year module sets: RIP v2 on a chain of
# routers with an OSPF area hung off one of them and mutual redistribution there, and a
# router on a stick with a VTP server, two VTP clients and native VLAN 99.


def edit(dev, old, new=None, within=None):
    """Replace (or with new=None, drop) the first config line that is exactly `old`,
    in the block headed `within` if given. Straight into the config, as a hand edit would."""
    lines = list(dev.running_config)
    start = 0 if within is None else lines.index(within)
    i = lines.index(old, start)
    lines[i : i + 1] = [] if new is None else [new]
    dev.running_config = lines


def routing_net():
    """PC0-R1=R2=R3=R4-PC1 over serial, RIP v2; R3-R5 Ethernet and R5-PC2 in OSPF area 10;
    R3 redistributes both ways."""
    net = pktlib.new(seed=7)
    r = {n: net.router(f"R{n}", "1841+WIC-2T") for n in range(1, 6)}
    for a, b, subnet in ((1, 2, 12), (2, 3, 23), (3, 4, 34)):
        pa, pb = r[a]["s0/0/0" if a == 1 else "s0/0/1"], r[b]["s0/0/0"]
        pa.connect(pb)
        pa.address, pb.address = f"10.0.{subnet}.1/24", f"10.0.{subnet}.2/24"
        r[a].config([f"interface {pa.name}", " clock rate 64000"])
    r[3]["fa0/0"].connect(r[5]["fa0/0"])
    r[3]["fa0/0"].address, r[5]["fa0/0"].address = "10.0.35.1/24", "10.0.35.2/24"
    for n, router, lan in ((0, 1, 1), (1, 4, 4), (2, 5, 5)):
        rp = r[router]["fa0/1" if router == 5 else "fa0/0"]
        net.pc(f"PC{n}", ip=f"192.168.{lan}.10/24", gateway=f"192.168.{lan}.1")["fa0"].connect(rp)
        rp.address = f"192.168.{lan}.1/24"
    rip = {1: ["10.0.0.0", "192.168.1.0"], 2: ["10.0.0.0"], 3: ["10.0.0.0"], 4: ["10.0.0.0", "192.168.4.0"]}
    for n, nets in rip.items():
        r[n].config(["router rip", " version 2", *(f" network {x}" for x in nets), " no auto-summary"])
    # R3's RIP network 10.0.0.0 covers 10.0.35.0 too (classful), so R3-R5 is RIP-only on
    # R3's side; R5 doesn't run RIP, so there's nothing to disagree with
    r[3].config(
        ["router ospf 1", " redistribute rip subnets", " network 10.0.35.0 0.0.0.255 area 10"]
        + ["router rip", " redistribute ospf 1 metric 1"]
    )
    r[5].config(["router ospf 1", " network 10.0.35.0 0.0.0.255 area 10", " network 192.168.5.0 0.0.0.255 area 10"])
    return net


def switching_net():
    """R1 on a stick to SW0 (VTP server, domain LAB), SW0 trunks to clients SW1 and SW2, native
    VLAN 99 everywhere; PC1 in VLAN 10 on SW1, PC2 in VLAN 20 on SW2."""
    net = pktlib.new(seed=8)
    r1 = net.router("R1", "2911")
    sw = [net.switch(f"SW{n}") for n in range(3)]
    r1["g0/1"].connect(sw[0]["g0/1"])
    sw[0]["fa0/1"].connect(sw[1]["fa0/1"])
    sw[0]["fa0/2"].connect(sw[2]["fa0/1"])
    for vid, name in ((10, "SALES"), (20, "TECH"), (99, "NATIVE")):
        sw[0].add_vlan(vid, name)
    trunk = [" switchport mode trunk", " switchport trunk native vlan 99"]
    sw[0].config(["vtp mode server", "vtp domain LAB", "vtp password pw"])
    for port in ("g0/1", "fa0/1", "fa0/2"):
        sw[0].config([f"interface {port}", *trunk])
    for n, vid in ((1, 10), (2, 20)):
        sw[n].config(["vtp mode client", "vtp domain LAB", "vtp password pw", "interface fa0/1", *trunk])
        sw[n].config(["interface fa0/2", " switchport mode access", f" switchport access vlan {vid}"])
        pc = net.pc(f"PC{n}", ip=f"192.168.{vid}.10/24", gateway=f"192.168.{vid}.1")
        pc["fa0"].connect(sw[n]["fa0/2"])
    r1.config(["interface g0/1", " no shutdown"])
    for vid in (10, 20):
        r1.config(
            [f"interface g0/1.{vid}", f" encapsulation dot1Q {vid}", f" ip address 192.168.{vid}.1 255.255.255.0"]
        )
    return net


def found(net, text):
    """The audit's lines containing `text`."""
    return [p for p in audit(net) if text in p]


def test_the_base_networks_audit_clean():
    assert audit(routing_net()) == []
    assert audit(switching_net()) == []


def test_a_network_statement_missing_on_one_side_of_a_link():
    net = routing_net()
    edit(net.device("R1"), " network 10.0.0.0")
    (p,) = found(net, "network statements don't cover")
    assert p == (
        "R1 and R2 both run RIP and share 10.0.12.0/24, but R1's RIP network statements don't cover "
        "R1.Serial0/0/0 (10.0.12.1)"
    )
    assert p.devices == ("R1", "R2")
    assert found(net, "R1.FastEthernet0/0 (192.168.1.0/24, with PC0) isn't in") == []  # still in `network 192.168.1.0`


def test_an_ospf_wildcard_that_misses_the_link():
    net = routing_net()
    edit(net.device("R5"), " network 10.0.35.0 0.0.0.255 area 10", " network 10.0.35.0 0.0.0.0 area 10")
    assert found(net, "R5 and R3 both run OSPF and share 10.0.35.0/24, but R5's OSPF network statements")


def test_rip_version_mismatch():
    net = routing_net()
    edit(net.device("R4"), " version 2")
    assert found(net, "RIP version mismatch on R3.Serial0/0/1 and R4.Serial0/0/0 (10.0.34.0/24): R3 runs version 2")


def test_passive_interface_towards_a_neighbour():
    net = routing_net()
    net.device("R1").config(["router rip", " passive-interface s0/0/0"])
    assert found(net, "R1.Serial0/0/0 is a passive-interface under `router rip`, but R2 runs RIP")
    # towards the LAN it's good practice, not a fault
    net = routing_net()
    net.device("R1").config(["router rip", " passive-interface fa0/0"])
    assert audit(net) == []
    # `passive-interface default` with the link taken back out is fine too
    net.device("R1").config(["router rip", " passive-interface default", " no passive-interface s0/0/0"])
    assert audit(net) == []


def test_ospf_area_mismatch():
    net = routing_net()
    edit(net.device("R5"), " network 10.0.35.0 0.0.0.255 area 10", " network 10.0.35.0 0.0.0.255 area 0")
    (p,) = found(net, "area mismatch")
    assert p == (
        "OSPF area mismatch on R3.FastEthernet0/0 and R5.FastEthernet0/0 (10.0.35.0/24): "
        "R3 has it in area 10, R5 in area 0"
    )
    # area 0.0.0.10 is area 10
    edit(net.device("R5"), " network 10.0.35.0 0.0.0.255 area 0", " network 10.0.35.0 0.0.0.255 area 0.0.0.10")
    assert audit(net) == []


def test_eigrp_as_mismatch():
    net = pktlib.new(seed=9)
    a, b = net.router("A", "2911"), net.router("B", "2911")
    a["g0/0"].connect(b["g0/0"])
    a["g0/0"].address, b["g0/0"].address = "10.1.1.1/30", "10.1.1.2/30"
    a.config(["router eigrp 10", " network 10.1.1.0 0.0.0.3"])
    b.config(["router eigrp 20", " network 10.1.1.0 0.0.0.3"])
    assert found(net, "EIGRP AS mismatch on A.GigabitEthernet0/0 and B.GigabitEthernet0/0 (10.1.1.0/30)")


def test_a_lan_with_hosts_nothing_advertises():
    net = routing_net()
    edit(net.device("R5"), " network 192.168.5.0 0.0.0.255 area 10")
    (p,) = audit(net)
    assert p == (
        "R5.FastEthernet0/1 (192.168.5.0/24, with PC2) isn't in any of R5's OSPF network statements, "
        "so R5 doesn't advertise it"
    )
    # `redistribute connected` covers it, and so does another router's static route
    net.device("R5").config(["router ospf 1", " redistribute connected subnets"])
    assert audit(net) == []
    net = routing_net()
    edit(net.device("R5"), " network 192.168.5.0 0.0.0.255 area 10")
    net.device("R3").config(["ip route 192.168.5.0 255.255.255.0 10.0.35.2"])
    # the LAN check is satisfied, but the RIP side only hears of it once R3 passes it on
    assert all("doesn't put that route into RIP (no `redistribute static`" in p for p in audit(net))
    net.device("R3").config(["router rip", " redistribute static metric 1"])
    assert audit(net) == []


def test_redistribution_in_one_direction_only():
    net = routing_net()
    edit(net.device("R3"), " redistribute rip subnets")
    assert found(
        net, "R3 redistributes OSPF into RIP but not RIP into OSPF (no `redistribute rip` under `router ospf 1`)"
    )


def test_redistribute_into_rip_with_no_metric():
    net = routing_net()
    edit(net.device("R3"), " redistribute ospf 1 metric 1", " redistribute ospf 1")
    assert found(net, "R3: `redistribute ospf 1` under `router rip` has no metric, and no default-metric is set")
    net.device("R3").config(["router rip", " default-metric 2"])
    assert audit(net) == []


def test_static_route_next_hop_off_every_subnet():
    net = routing_net()
    net.device("R1").config(["ip route 0.0.0.0 0.0.0.0 10.9.9.9"])
    assert found(net, "R1: `ip route 0.0.0.0 0.0.0.0 10.9.9.9`: next hop 10.9.9.9 isn't in any of R1's subnets")
    net = routing_net()
    net.device("R1").config(["ip route 0.0.0.0 0.0.0.0 10.0.12.2", "ip route 10.5.0.0 255.255.0.0 Serial0/0/0"])
    assert audit(net) == []


def test_rip_auto_summary_is_a_hardening_point():
    """Auto-summary only breaks routing with discontiguous networks, which the base network
    doesn't have, so it's not in the plain audit; labs ask for `no auto-summary` with v2."""
    net = routing_net()
    edit(net.device("R2"), " no auto-summary")
    assert audit(net) == []
    assert audit(net, hardening=True) == [
        "R2: `router rip` runs version 2 with auto-summary on (no `no auto-summary`), "
        "and R2.Serial0/0/0 is a subnet that it summarises"
    ]


def test_rip_auto_summary_with_only_whole_classful_networks_is_quiet(net):
    """Every network a /24 of a class C: auto-summary summarises each to itself."""
    a, b = net.router("A", "2911"), net.router("B", "2911")
    a["g0/0"].connect(b["g0/0"])
    a["g0/0"].address, b["g0/0"].address = "200.1.1.1/24", "200.1.1.2/24"
    for r in (a, b):
        r.config(["router rip", " version 2", " network 200.1.1.0"])
    assert audit(net, hardening=True) == []


def test_trunk_on_one_end_access_on_the_other():
    net = switching_net()
    edit(net.device("SW2"), " switchport mode trunk", " switchport mode access")
    (p,) = found(net, "is a trunk but")
    assert (
        p == "SW0.FastEthernet0/2 is a trunk but SW2.FastEthernet0/1, at the other end of its cable, is an access port"
    )
    assert p.devices == ("SW0", "SW2")


def test_switch_link_with_access_ports_in_different_vlans(net):
    a, b = net.switch("A"), net.switch("B")
    a["fa0/1"].connect(b["fa0/1"])
    a.config(["interface fa0/1", " switchport mode access", " switchport access vlan 10"])
    b.config(["interface fa0/1", " switchport mode access", " switchport access vlan 20"])
    assert found(net, "A.FastEthernet0/1 (access, VLAN 10) and B.FastEthernet0/1 (access, VLAN 20) are cabled")


def test_native_vlan_mismatch():
    net = switching_net()
    edit(net.device("SW1"), " switchport trunk native vlan 99")
    assert found(
        net, "Native VLAN mismatch on the trunk SW0.FastEthernet0/1 (native 99) to SW1.FastEthernet0/1 (native 1)"
    )


def test_native_vlan_mismatch_with_the_router():
    net = switching_net()
    net.device("R1").config(["interface g0/1.10", " encapsulation dot1Q 10 native"])
    assert found(net, "Native VLAN mismatch on R1.GigabitEthernet0/1 (`encapsulation dot1Q 10 native`)")


def test_router_on_a_stick_to_an_access_port():
    net = switching_net()
    edit(net.device("SW0"), " switchport mode trunk", " switchport mode access", "interface GigabitEthernet0/1")
    assert found(net, "R1.GigabitEthernet0/1 has dot1Q sub-interfaces (VLAN 10, 20) but SW0.GigabitEthernet0/1 is")


def test_allowed_list_leaving_out_a_vlan_used_beyond_it():
    net = switching_net()
    net.device("SW0").config(["interface fa0/2", " switchport trunk allowed vlan 1,10,99"])
    (p,) = audit(net)
    assert p == (
        "SW0.FastEthernet0/2 (`switchport trunk allowed vlan 1,10,99`) leaves out VLAN 20, which is used on "
        "both sides of its cable to SW2.FastEthernet0/1: R1.GigabitEthernet0/1.20, SW2.FastEthernet0/2"
    )
    # `add` puts it back
    net.device("SW0").config(["interface fa0/2", " switchport trunk allowed vlan add 20"])
    assert audit(net) == []


def test_allowed_list_on_a_redundant_link_is_left_alone():
    """With a second path between the two sides, pruning a VLAN off one link is a design choice."""
    net = switching_net()
    sw1, sw2 = net.device("SW1"), net.device("SW2")
    sw1["fa0/3"].connect(sw2["fa0/3"])
    for s in (sw1, sw2):
        s.config(["interface fa0/3", " switchport mode trunk", " switchport trunk native vlan 99"])
    net.device("SW0").config(["interface fa0/2", " switchport trunk allowed vlan 1,10,99"])
    assert audit(net) == []


def test_access_vlan_differs_from_the_gateway_vlan():
    net = switching_net()
    net.device("SW2").config(["interface fa0/2", " switchport access vlan 10"])
    (p,) = audit(net)
    assert p == (
        "PC2 is on SW2.FastEthernet0/2 in VLAN 10, but its gateway 192.168.20.1 (R1.GigabitEthernet0/1.20) "
        "is in VLAN 20"
    )
    assert p.devices == ("PC2", "SW2", "R1")


def test_a_vtp_client_vlan_missing_from_the_server():
    net = switching_net()
    net.device("SW0").remove_vlan(20)
    assert found(net, "SW2.FastEthernet0/2 is in VLAN 20, which isn't in the VLAN database of SW0, the VTP server")
    assert found(net, "R1.GigabitEthernet0/1.20 tags VLAN 20, which isn't in the VLAN database of any switch")


def test_a_transparent_switch_needs_its_own_vlans():
    net = switching_net()
    sw2 = net.device("SW2")
    sw2.config(["vtp mode transparent"])
    assert audit(net) == []  # transparent is fine in itself
    # config() would create VLAN 40, as IOS does; a file can still arrive without it
    edit(sw2, "interface FastEthernet0/3", "interface FastEthernet0/3\n switchport access vlan 40")
    sw2.running_config = "\n".join(sw2.running_config).split("\n")
    net.pc("PC3", ip="192.168.20.11/24", gateway="192.168.20.1")["fa0"].connect(sw2["fa0/3"])
    assert found(
        net, "SW2.FastEthernet0/3 is in VLAN 40, which isn't in SW2's own VLAN database (it's VTP transparent)"
    )


def test_vtp_domain_and_password_mismatch():
    net = switching_net()
    net.device("SW1").config(["vtp domain lab"])
    assert found(
        net, "VTP domain mismatch across the trunk SW0.FastEthernet0/1 to SW1.FastEthernet0/1: SW0 is in 'LAB'"
    )
    net = switching_net()
    net.device("SW2").config(["vtp password secret"])
    assert found(net, "VTP password mismatch across the trunk SW0.FastEthernet0/2 to SW2.FastEthernet0/1")


def test_a_switch_with_no_vtp_domain_is_not_a_mismatch(net):
    """A switch with no domain takes the first one it hears, so '' against 'LAB' says nothing."""
    a, b = net.switch("A"), net.switch("B")
    a["fa0/1"].connect(b["fa0/1"])
    a.config(["vtp domain LAB", "vtp password pw", "interface fa0/1", " switchport mode trunk"])
    b.config(["interface fa0/1", " switchport mode trunk"])
    assert audit(net) == []


def test_a_dot1q_tag_no_switch_has():
    net = switching_net()
    edit(net.device("R1"), " encapsulation dot1Q 20", " encapsulation dot1Q 30")
    assert found(net, "R1.GigabitEthernet0/1.20 tags VLAN 30, which isn't in the VLAN database of any switch behind")
    assert found(net, "PC2 is on SW2.FastEthernet0/2 in VLAN 20, but its gateway 192.168.20.1")


def test_a_shut_sub_interface_used_as_a_gateway():
    net = switching_net()
    net.device("R1").config(["interface g0/1.10", " shutdown"])
    (p,) = audit(net)
    assert p == "R1.GigabitEthernet0/1.10 is shut down, and PC1 uses it (192.168.10.1) as its gateway"


def test_a_switch_port_to_a_host_shut_down():
    """Until Dec 2026 only router ports were checked; a switch-to-switch port can be shut on
    purpose (a loop broken by hand), so switch ports count only where a host is on the cable."""
    net = switching_net()
    net.device("SW1").config(["interface fa0/2", " shutdown"])
    assert audit(net) == ["SW1.FastEthernet0/2 is cabled but shut down"]
    net = switching_net()
    sw1, sw2 = net.device("SW1"), net.device("SW2")
    sw1["fa0/3"].connect(sw2["fa0/3"])
    sw1.config(["interface fa0/3", " shutdown"])
    assert audit(net) == []


def test_a_host_mask_that_differs_from_its_gateway():
    net = routing_net()
    net.device("PC0").set_ip("192.168.1.10/16", "192.168.1.1")
    assert (
        "PC0.FastEthernet0 is 192.168.1.10/16 (192.168.0.0/16) but its gateway R1.FastEthernet0/0 "
        "is 192.168.1.1/24 (192.168.1.0/24)"
    ) in audit(net)


def test_a_gateway_on_a_secondary_address_is_in_its_own_subnet():
    """Found by stress/routing/rt06: a PC on a router's secondary subnet was compared
    with the primary one."""
    net = routing_net()
    net.device("R1").config(["interface fa0/0", " ip address 172.16.1.1 255.255.255.0 secondary"])
    net.device("PC0").set_ip("172.16.1.10/24", "172.16.1.1")
    assert found(net, "but its gateway") == []


def test_routers_sharing_a_lan_through_a_switch():
    """Neighbours are found by shared subnet, so a switch between them makes no difference."""
    net = pktlib.new(seed=10)
    sw = net.switch("SW")
    rs = [net.router(f"R{n}", "2911") for n in (1, 2)]
    for n, r in enumerate(rs, 1):
        r["g0/0"].connect(sw[f"fa0/{n}"])
        r["g0/0"].address = f"10.0.0.{n}/24"
        r["g0/1"].address = f"10.{n}.0.1/24"
        r.config(["router ospf 1", " network 10.0.0.0 0.0.0.255 area 0", f" network 10.{n}.0.0 0.0.0.255 area 0"])
    assert audit(net) == []
    edit(rs[1], " network 10.0.0.0 0.0.0.255 area 0", " network 10.0.0.0 0.0.0.255 area 1")
    assert found(net, "OSPF area mismatch on R1.GigabitEthernet0/0 and R2.GigabitEthernet0/0 (10.0.0.0/24)")


# ---- the harder faults (a second round: DTP, port security, ACLs, OSPF timers and keys, ...)


def test_port_mode_reads_two_word_modes(net):
    sw = net.switch("S")
    sw.config(["interface fa0/1", " switchport mode dynamic auto", "interface fa0/2", " sw mode dyn desirable"])
    sw.config(["interface fa0/3", " switchport mode trunk"])
    assert [sw[p].mode for p in ("fa0/1", "fa0/2", "fa0/3", "fa0/4")] == [
        "dynamic auto",
        "dyn desirable",
        "trunk",
        None,
    ]


def test_dtp_auto_on_both_ends():
    net = switching_net()
    for d, port in (("SW0", "FastEthernet0/1"), ("SW1", "FastEthernet0/1")):
        edit(net.device(d), " switchport mode trunk", " switchport mode dynamic auto", f"interface {port}")
    assert found(net, "SW0.FastEthernet0/1 and SW1.FastEthernet0/1 are both `switchport mode dynamic auto`")


def test_nonegotiate_trunk_facing_a_dynamic_port():
    net = switching_net()
    net.device("SW0").config(["interface fa0/2", " switchport nonegotiate"])
    assert audit(net) == []  # facing a trunk it's good practice
    edit(net.device("SW2"), " switchport mode trunk", " switchport mode dynamic desirable", "interface FastEthernet0/1")
    assert found(net, "SW0.FastEthernet0/2 is a trunk with `switchport nonegotiate` (no DTP), but SW2.FastEthernet0/1")


def test_bpdu_guard_towards_a_switch_but_not_a_host():
    net = switching_net()
    net.device("SW1").config(["interface fa0/2", " spanning-tree portfast", " spanning-tree bpduguard enable"])
    assert audit(net) == []
    net.device("SW1").config(["interface fa0/1", " spanning-tree bpduguard enable"])
    assert found(net, "SW1.FastEthernet0/1 has `spanning-tree bpduguard enable` but is cabled to SW0.FastEthernet0/1")


def test_port_security_for_a_mac_that_isnt_the_host():
    net = switching_net()
    sw1, mac = net.device("SW1"), net.device("PC1")["fa0"].mac
    sw1.config(["interface fa0/2", " switchport port-security", f" switchport port-security mac-address sticky {mac}"])
    assert audit(net) == []
    edit(
        sw1,
        f" switchport port-security mac-address sticky {mac}",
        " switchport port-security mac-address 0001.0002.0003",
    )
    assert found(net, "SW1.FastEthernet0/2 has port security for 0001.0002.0003 (maximum 1, violation shutdown)")
    sw1.config(["interface fa0/2", " switchport port-security maximum 2"])  # room left for PC1
    assert audit(net) == []


def test_a_sub_interface_on_a_port_with_no_cable():
    net = switching_net()
    r1 = net.device("R1")
    r1.config(["interface g0/0.30", " encapsulation dot1Q 30", " ip address 192.168.30.1 255.255.255.0"])
    assert found(
        net, "R1.GigabitEthernet0/0.30 (VLAN 30, 192.168.30.1/24) is on GigabitEthernet0/0, which has no cable"
    )


def test_vtp_mode_in_the_config_text_against_the_saved_mode():
    net = switching_net()
    sw1 = net.device("SW1")
    sw1.engine.find("VTP/MODE").text = "2"  # transparent, as Packet Tracer saves it
    assert found(net, "SW1's config says `vtp mode client`, but the VTP mode saved for it")


def test_router_port_and_its_hosts_in_different_access_vlans(net):
    r, sw = net.router("R", "2911"), net.switch("SW")
    r["g0/0"].connect(sw["fa0/1"])
    r["g0/0"].address = "10.0.0.1/24"
    net.pc("PC", ip="10.0.0.10/24", gateway="10.0.0.1")["fa0"].connect(sw["fa0/2"])
    assert audit(net) == []
    sw.config(["interface fa0/1", " switchport access vlan 28"])
    assert found(net, "PC is on SW.FastEthernet0/2 in VLAN 1, but its gateway 10.0.0.1 (R.GigabitEthernet0/0, on")


def test_serial_encapsulation_mismatch():
    net = routing_net()
    net.device("R4").config(["interface s0/0/0", " encapsulation ppp"])
    assert found(net, "Serial encapsulation mismatch: R3.Serial0/0/1 is HDLC, R4.Serial0/0/0 is PPP")
    net.device("R3").config(["interface s0/0/1", " encapsulation ppp"])
    assert audit(net) == []


def test_ospf_timer_mismatch():
    net = routing_net()
    net.device("R5").config(["interface fa0/0", " ip ospf hello-interval 5"])
    assert found(
        net, "OSPF timers differ on R3.FastEthernet0/0 and R5.FastEthernet0/0 (10.0.35.0/24): R3 hello 10 dead 40"
    )
    net.device("R3").config(["interface fa0/0", " ip ospf hello-interval 5"])
    assert audit(net) == []


def test_ospf_authentication_and_keys():
    net = routing_net()
    for name, key in (("R3", "LabKey"), ("R5", "labkey")):
        net.device(name).config(
            ["interface fa0/0", " ip ospf authentication message-digest", f" ip ospf message-digest-key 1 md5 {key}"]
        )
    assert found(net, "OSPF MD5 keys differ on R3.FastEthernet0/0 and R5.FastEthernet0/0")
    edit(net.device("R5"), " ip ospf message-digest-key 1 md5 labkey", " ip ospf message-digest-key 1 md5 LabKey")
    assert audit(net) == []
    edit(net.device("R5"), " ip ospf authentication message-digest", None)
    assert found(net, "OSPF authentication differs on R3.FastEthernet0/0 and R5.FastEthernet0/0")


def test_redistribute_from_a_process_that_doesnt_exist():
    net = routing_net()
    edit(net.device("R3"), " redistribute ospf 1 metric 1", " redistribute ospf 10 metric 1")
    assert found(net, "R3: `redistribute ospf 10 metric 1` under `router rip`, but R3 has no `router ospf 10`")


def test_rip_seed_metric_at_the_hop_limit():
    net = routing_net()
    edit(net.device("R3"), " redistribute ospf 1 metric 1", " redistribute ospf 1 metric 15")
    assert found(net, "starts those routes at 15 hops, and RIP counts 16 as unreachable")


def test_static_route_to_a_next_hop_nobody_has():
    net = routing_net()
    net.device("R4").config(["ip route 192.168.5.0 255.255.255.128 192.168.4.254"])
    assert found(
        net, "R4: `ip route 192.168.5.0 255.255.255.128 192.168.4.254`: no device in the file has the next hop"
    )


def test_static_route_pointing_back():
    net = routing_net()
    net.device("R2").config(["ip route 192.168.4.0 255.255.255.0 10.0.12.1"])
    assert found(net, "sends 192.168.4.0/24 to R1, which can only reach it back through R2 (it's on R4)")
    net = routing_net()
    net.device("R2").config(["ip route 192.168.4.0 255.255.255.0 10.0.23.2"])  # the right way
    assert audit(net) == []


def test_an_inbound_acl_that_drops_the_neighbours_routing_updates():
    net = routing_net()
    net.device("R3").config(
        ["access-list 101 permit ip host 10.0.23.1 host 10.0.23.2", "access-list 101 permit icmp any any"]
        + ["interface s0/0/0", " ip access-group 101 in"]
    )
    assert found(net, "R3.Serial0/0/0 has `ip access-group 101 in`, and ACL 101 doesn't permit RIP from R2")
    net.device("R3").config(["access-list 101 permit udp any any eq rip"])
    assert audit(net) == []


def test_an_acl_that_passes_echo_but_not_echo_reply():
    net = switching_net()
    net.device("R1").config(
        ["ip access-list extended V20", " permit icmp 192.168.20.0 0.0.0.255 any echo"]
        + ["interface g0/1.20", " ip access-group V20 in"]
    )
    assert found(net, "R1.GigabitEthernet0/1.20 has `ip access-group V20 in`, and ACL V20 permits ICMP echo but not")
    net.device("R1").config(["ip access-list extended V20", " permit icmp 192.168.20.0 0.0.0.255 any echo-reply"])
    assert audit(net) == []


def test_an_acl_policy_is_not_a_contradiction():
    """Denying one subnet's pings to another both ways may be the brief: nothing to flag."""
    net = switching_net()
    net.device("R1").config(
        ["access-list 120 deny icmp 192.168.10.0 0.0.0.255 192.168.20.0 0.0.0.255"]
        + ["access-list 120 permit ip any any", "interface g0/1.10", " ip access-group 120 in"]
    )
    assert audit(net) == []


def test_red_herrings_stay_quiet():
    """Things a troubleshooting lab plants to look wrong that aren't: labels, a PC port in
    dynamic desirable, portfast and BPDU guard on a host port, `bandwidth` on a RIP link, an
    allowed list that still carries what's needed, and a shut, uncabled port reusing an
    address (it never uses it)."""
    net = routing_net()
    net.device("R2").config(["interface s0/0/0", " description DCE end - clock rate set here", " bandwidth 128"])
    net.device("R1").config(["interface fa0/1", " ip address 192.168.4.1 255.255.255.0", " shutdown"])
    assert audit(net) == []
    net = switching_net()
    sw = net.device("SW1")
    sw.config(["interface fa0/2", " switchport mode dynamic desirable", " spanning-tree portfast"])
    sw.config(["interface fa0/2", " spanning-tree bpduguard enable", " description uplink to SW9"])
    net.device("SW0").config(["interface fa0/1", " switchport trunk allowed vlan 10,99"])
    assert audit(net) == []


# ---- third round: a model of the control plane, DHCP, EtherChannel, layer 3 switches.
# The base is a small campus: R1 on a stick to DSW (DHCP for VLANs 10 and 20, static
# printer in 30), LACP bundle DSW-ASW, OSPF area 0 R1-R2, area 1 R2-R3 with a server,
# R2's default to an ISP with a web server, originated into OSPF.


def campus_net():
    net = pktlib.new(seed=11)
    r1, r2, r3, isp = (net.router(n, "2911") for n in ("R1", "R2", "R3", "ISP"))
    dsw, asw = net.switch("DSW"), net.switch("ASW")
    for a, ap, b, bp, sub in (
        (r1, "g0/1", r2, "g0/0", 12),
        (r2, "g0/1", r3, "g0/0", 23),
        (r2, "g0/2", isp, "g0/0", 99),
    ):
        a[ap].connect(b[bp])
        a[ap].address, b[bp].address = f"10.0.{sub}.1/30", f"10.0.{sub}.2/30"
    r3["g0/1"].address, isp["g0/1"].address = "10.30.0.1/24", "198.51.100.1/24"
    net.server("FILES", ip="10.30.0.10/24", gateway="10.30.0.1")["fa0"].connect(r3["g0/1"])
    net.server("WEB", ip="198.51.100.10/24", gateway="198.51.100.1")["fa0"].connect(isp["g0/1"])
    r1["g0/0"].connect(dsw["g0/1"])
    for p in ("fa0/23", "fa0/24"):
        dsw[p].connect(asw[p])
    trunk = [" switchport mode trunk", " switchport trunk native vlan 99", " switchport trunk allowed vlan 10,20,30,99"]
    for sw, mode in ((dsw, "active"), (asw, "passive")):
        for v in (10, 20, 30, 99):
            sw.add_vlan(v)
        sw.config(["interface port-channel 1", *trunk])
        sw.config(["interface range fa0/23 - 24", *trunk, f" channel-group 1 mode {mode}"])
    dsw.config(["interface g0/1", *trunk])
    r1.config(["interface g0/0", " no shutdown"])
    for vid, net_ in ((10, "10.10.10"), (20, "10.10.20"), (30, "10.10.30"), (99, "10.10.99")):
        native = " native" if vid == 99 else ""
        r1.config(
            [f"interface g0/0.{vid}", f" encapsulation dot1Q {vid}{native}", f" ip address {net_}.1 255.255.255.0"]
        )
    r1.config(["ip dhcp excluded-address 10.10.10.1 10.10.10.10", "ip dhcp excluded-address 10.10.20.1 10.10.20.10"])
    for name, net_ in (("STAFF", "10.10.10"), ("STUDENTS", "10.10.20")):
        r1.config([f"ip dhcp pool {name}", f" network {net_}.0 255.255.255.0", f" default-router {net_}.1"])
    for i, (sw, port, vid) in enumerate(((dsw, "fa0/1", 10), (asw, "fa0/1", 10), (asw, "fa0/2", 20)), 1):
        sw.config([f"interface {port}", " switchport mode access", f" switchport access vlan {vid}"])
        pc = net.pc(f"PC{i}")
        pc.dhcp = True
        pc["fa0"].connect(sw[port])
    asw.config(["interface fa0/3", " switchport mode access", " switchport access vlan 30"])
    net.pc("PRN", ip="10.10.30.10/24", gateway="10.10.30.1")["fa0"].connect(asw["fa0/3"])
    r1.config(["router ospf 1", " network 10.0.12.0 0.0.0.3 area 0", " network 10.10.0.0 0.0.255.255 area 10"])
    r2.config(["router ospf 1", " network 10.0.12.0 0.0.0.3 area 0", " network 10.0.23.0 0.0.0.3 area 1"])
    r2.config(["router ospf 1", " default-information originate", "ip route 0.0.0.0 0.0.0.0 10.0.99.2"])
    r3.config(["router ospf 1", " network 10.0.23.0 0.0.0.3 area 1", " network 10.30.0.0 0.0.0.255 area 1"])
    isp.config(["ip route 10.0.0.0 255.0.0.0 10.0.99.1"])
    return net


def test_the_campus_base_audits_clean():
    assert audit(campus_net()) == []


def test_a_default_route_not_given_to_ospf():
    """The router that keeps the default to itself is named; the routers without a way out
    follow from it and aren't listed again."""
    net = campus_net()
    edit(net.device("R2"), " default-information originate")
    assert audit(net) == [
        "R2 has `ip route 0.0.0.0 0.0.0.0 10.0.99.2` but doesn't originate it into OSPF (no "
        "`default-information originate`), and no other OSPF router has a default"
    ]


def test_a_route_back_that_misses_the_lans():
    net = campus_net()
    edit(net.device("ISP"), "ip route 10.0.0.0 255.0.0.0 10.0.99.1", "ip route 10.0.0.0 255.255.0.0 10.0.99.1")
    found_ = audit(net)
    assert any(
        p.startswith("ISP has no route to 10.10.10.0/24")
        and "its `ip route 10.0.0.0 255.255.0.0 10.0.99.1` doesn't cover" in p
        for p in found_
    ), found_


def test_a_static_route_out_a_lan_with_no_router():
    """Longest match still prefers OSPF's /24s here, but the route itself can't work."""
    net = campus_net()
    net.device("R3").config(["ip route 10.10.0.0 255.255.0.0 GigabitEthernet0/1"])
    assert audit(net) == [
        "R3: `ip route 10.10.0.0 255.255.0.0 GigabitEthernet0/1` sends 10.10.0.0/16 out GigabitEthernet0/1, "
        "but no router is on that segment (10.30.0.0/24, with FILES) to take it"
    ]


def test_a_default_out_the_wrong_interface():
    net = campus_net()
    edit(net.device("R2"), "ip route 0.0.0.0 0.0.0.0 10.0.99.2", "ip route 0.0.0.0 0.0.0.0 GigabitEthernet0/1")
    assert found(net, "R2: `ip route 0.0.0.0 0.0.0.0 GigabitEthernet0/1`: nothing on R2.GigabitEthernet0/1's segment")


def test_ospf_stub_flag_on_one_side_and_a_backbone_in_pieces():
    net = campus_net()
    net.device("R3").config(["router ospf 1", " area 1 stub"])
    assert found(net, "OSPF area 1 is normal on R2 but stub on R3")
    net = campus_net()
    edit(net.device("R3"), " network 10.30.0.0 0.0.0.255 area 1", " network 10.30.0.0 0.0.0.255 area 0")
    assert found(net, "OSPF area 0 is in 2 pieces that no area 0 link joins: R1, R2 | R3")


def test_a_stub_area_on_its_only_router_is_fine():
    net = campus_net()
    net.device("R1").config(["router ospf 1", " area 10 stub"])
    assert audit(net) == []


def test_nat_makes_private_networks_unreachable_on_purpose():
    net = campus_net()
    edit(net.device("ISP"), "ip route 10.0.0.0 255.0.0.0 10.0.99.1")
    net.device("R2").config(
        ["ip nat inside source list 1 interface g0/2 overload", "access-list 1 permit 10.0.0.0 0.255.255.255"]
    )
    assert not found(net, "ISP has no route")


def test_dhcp_default_router_that_nobody_has_or_outside_the_pool():
    net = campus_net()
    edit(net.device("R1"), " default-router 10.10.20.1", " default-router 10.10.20.254")
    assert found(net, "R1: DHCP pool STUDENTS has `default-router 10.10.20.254`, which no device has")
    net = campus_net()
    edit(net.device("R1"), " default-router 10.10.20.1", " default-router 10.10.30.1")
    assert found(net, "R1: DHCP pool STUDENTS (10.10.20.0/24) has `default-router 10.10.30.1`, outside the pool's")


def test_dhcp_exclusions_that_leave_nothing():
    net = campus_net()
    edit(
        net.device("R1"),
        "ip dhcp excluded-address 10.10.10.1 10.10.10.10",
        "ip dhcp excluded-address 10.10.10.1 10.10.10.254",
    )
    assert found(net, "R1: `ip dhcp excluded-address` covers every address of DHCP pool STAFF")


def test_dhcp_pool_for_a_network_no_interface_has():
    net = campus_net()
    edit(net.device("R1"), " network 10.10.20.0 255.255.255.0", " network 10.10.21.0 255.255.255.0")
    (p,) = found(net, "has DHCP clients")
    assert p.startswith("R1.GigabitEthernet0/0.20 (10.10.20.0/24) has DHCP clients (PC3 on ASW.FastEthernet0/2")
    assert p.endswith("its pool STUDENTS is for 10.10.21.0/24, which none of its interfaces is in")


def test_dhcp_client_in_a_vlan_with_no_pool():
    net = campus_net()
    net.device("ASW").config(["interface fa0/2", " switchport access vlan 30"])
    assert found(
        net, "R1.GigabitEthernet0/0.30 (10.10.30.0/24) has DHCP clients (PC3 on ASW.FastEthernet0/2 in VLAN 30)"
    )


def test_dhcp_relay_to_a_server_with_and_without_the_pool():
    """A pool on R2 for VLAN 20, reached through `ip helper-address` on R1: fine. Point the
    helper at R3, which has no pool, and the clients have nothing."""
    net = campus_net()
    r1, r2 = net.device("R1"), net.device("R2")
    r1.running_config = [ln for ln in r1.running_config if "10.10.20" not in ln or "ip address" in ln]
    r1.running_config = [ln for ln in r1.running_config if ln not in ("ip dhcp pool STUDENTS",)]
    r2.config(["ip dhcp pool STUDENTS", " network 10.10.20.0 255.255.255.0", " default-router 10.10.20.1"])
    r1.config(["interface g0/0.20", " ip helper-address 10.0.12.2"])
    assert audit(net) == []
    edit(r1, " ip helper-address 10.0.12.2", " ip helper-address 10.0.23.2")
    assert found(net, "ip helper-address 10.0.23.2` points at R3, which has no pool for it")


def test_a_static_host_inside_a_pool():
    net = campus_net()
    pc = net.device("PC1")
    pc.dhcp = False
    pc.set_ip("10.10.10.11/24", "10.10.10.1")
    assert found(net, "PC1 has the static address 10.10.10.11, which R1's DHCP pool STAFF can lease")


def test_etherchannel_protocol_and_mode_mismatches():
    net = campus_net()
    for p in ("FastEthernet0/23", "FastEthernet0/24"):
        edit(net.device("DSW"), " channel-group 1 mode active", " channel-group 1 mode desirable", f"interface {p}")
    (p,) = found(net, "EtherChannel mismatch")
    assert p == (
        "EtherChannel mismatch: DSW.FastEthernet0/23, FastEthernet0/24 `channel-group 1 mode desirable` and "
        "ASW.FastEthernet0/23, FastEthernet0/24 `channel-group 1 mode passive`: one end is LACP "
        "(active/passive), the other PAgP (desirable/auto)"
    )
    net = campus_net()
    for p in ("FastEthernet0/23", "FastEthernet0/24"):
        edit(net.device("DSW"), " channel-group 1 mode active", " channel-group 1 mode passive", f"interface {p}")
    assert found(net, "two LACP passive ends never start the negotiation")


def test_etherchannel_member_left_out_and_member_against_port_channel():
    net = campus_net()
    edit(net.device("ASW"), " channel-group 1 mode passive", None, "interface FastEthernet0/24")
    assert found(net, "DSW.FastEthernet0/24 is in `channel-group 1 mode active`, but ASW.FastEthernet0/24")
    net = campus_net()
    net.device("DSW").config(["interface port-channel 1", " switchport trunk native vlan 1"])
    assert found(net, "DSW.FastEthernet0/23 differs from its Port-channel1: native VLAN 99 against 1")


def test_channel_numbers_are_local():
    net = campus_net()
    asw = net.device("ASW")
    asw.running_config = [
        ln.replace("channel-group 1 mode", "channel-group 2 mode").replace("Port-channel1", "Port-channel2")
        for ln in asw.running_config
    ]
    assert audit(net) == []


def test_a_router_tag_on_the_switches_native_vlan():
    net = campus_net()
    edit(net.device("R1"), " encapsulation dot1Q 99 native", " encapsulation dot1Q 99")
    assert found(
        net, "R1.GigabitEthernet0/0.99 expects VLAN 99 tagged (`encapsulation dot1Q 99`), but DSW.GigabitEthernet0/1"
    )


def test_a_switch_between_two_users_of_a_vlan_that_lacks_it():
    net = campus_net()
    net.device("DSW").remove_vlan(30)
    assert found(net, "DSW has no VLAN 30 in its VLAN database, but VLAN 30 is used on both sides of it")


def test_switch_management_default_gateway():
    net = campus_net()
    asw = net.device("ASW")
    asw.config(["interface vlan 99", " ip address 10.10.99.3 255.255.255.0", "ip default-gateway 10.10.99.1"])
    assert audit(net) == []
    edit(asw, "ip default-gateway 10.10.99.1", "ip default-gateway 10.10.99.14")
    assert found(net, "ASW: `ip default-gateway 10.10.99.14`: no device in the file has 10.10.99.14")
    edit(asw, "ip default-gateway 10.10.99.14", "ip default-gateway 10.10.98.1")
    assert found(net, "ASW: `ip default-gateway 10.10.98.1` is outside its management subnet (10.10.99.0/24)")


def mls_net():
    """A 3560 routing two VLANs with SVIs, one access switch, one PC per VLAN."""
    net = pktlib.new(seed=12)
    mls, sw = net.multilayer("MLS"), net.switch("SW")
    mls["g0/1"].connect(sw["g0/1"])
    for d in (mls, sw):
        for v in (10, 20):
            d.add_vlan(v)
    mls.config(["ip routing", "interface g0/1", " switchport trunk encapsulation dot1q", " switchport mode trunk"])
    sw.config(["interface g0/1", " switchport mode trunk"])
    for v, port in ((10, "fa0/1"), (20, "fa0/2")):
        mls.config([f"interface vlan {v}", f" ip address 10.0.{v}.1 255.255.255.0", " no shutdown"])
        sw.config([f"interface {port}", " switchport mode access", f" switchport access vlan {v}"])
        net.pc(f"PC{v}", ip=f"10.0.{v}.10/24", gateway=f"10.0.{v}.1")["fa0"].connect(sw[port])
    return net


def test_layer3_switch_base_is_clean():
    assert audit(mls_net()) == []


def test_layer3_switch_without_ip_routing():
    net = mls_net()
    edit(net.device("MLS"), "ip routing", None)
    assert found(net, "MLS has no `ip routing`, but PC10, PC20 use its interfaces as their gateway")


def test_an_address_on_a_switchport_and_a_routed_port_facing_a_trunk(net):
    mls, sw = net.multilayer("MLS"), net.switch("SW")
    mls["fa0/1"].connect(sw["fa0/1"])
    sw.config(["interface fa0/1", " switchport mode trunk"])
    mls.running_config = [
        *mls.running_config[:-1],
        "interface FastEthernet0/2",
        " ip address 10.9.9.1 255.255.255.0",
        "end",
    ]
    assert found(net, "MLS.FastEthernet0/2 has `ip address` but is a switchport (no `no switchport`)")
    mls.config(["interface fa0/1", " no switchport", " ip address 10.8.8.1 255.255.255.0"])
    assert found(
        net,
        "MLS.FastEthernet0/1 is a routed port (`no switchport`), but SW.FastEthernet0/1 at the other end is a trunk",
    )


# ---- files from older Packet Tracers


def _old_style(net, old, new):
    """The network's XML with one cable end's port renamed, as an older release wrote it."""
    xml = pktlib.decode(net.to_bytes()).decode()
    assert f"<PORT>{old}</PORT>" in xml
    return pktlib.Network.from_xml(xml.replace(f"<PORT>{old}</PORT>", f"<PORT>{new}</PORT>", 1), strict=False)


def test_a_pc_port_named_without_its_number():
    """Packet Tracer 5.3.3 writes a PC's one port as "FastEthernet" in the cable record (a lab
    saved there, 4 Dec 2026: pktlib stopped with "has no port 'FastEthernet'")."""
    net = pktlib.new(seed=13)
    sw = net.switch("SW")
    net.pc("PC", ip="10.0.0.1/24")["fa0"].connect(sw["fa0/1"])
    old = _old_style(net, "FastEthernet0", "FastEthernet")
    pc = old.device("PC")
    assert pc.port("FastEthernet").name == "FastEthernet0"
    assert pc["fa0"].peer is not None and pc["fa0"].peer.name == "FastEthernet0/1"
    assert old.link_at("PC", "FastEthernet0") is not None
    assert audit(old) == []


def test_a_cable_to_a_port_nobody_has_is_a_finding_not_a_crash():
    net = pktlib.new(seed=13)
    sw = net.switch("SW")
    net.pc("PC", ip="10.0.0.1/24")["fa0"].connect(sw["fa0/1"])
    old = _old_style(net, "FastEthernet0", "Ethernet9")
    (p,) = audit(old)
    assert p.startswith("A cable can't be followed: PC has no port") and p.devices == ("PC", "SW")


def test_cli_audit_says_when_the_edition_is_untested(tmp_path):
    net = pktlib.new(seed=13)
    net.switch("SW")
    xml = pktlib.decode(net.to_bytes()).decode()
    version = pktlib.Network.from_xml(xml).version
    f = tmp_path / "old.pkt"
    f.write_bytes(
        pktlib.encode(xml.replace(f"<VERSION>{version}</VERSION>", "<VERSION>6.2.0.0052</VERSION>", 1).encode())
    )
    run = subprocess.run([sys.executable, "-m", "pktlib", "audit", str(f)], capture_output=True, text=True)
    assert run.returncode == 0 and "nothing found" in run.stdout
    assert "saved by Packet Tracer 6.2.0.0052, which pktlib wasn't tested on" in run.stderr


# ---- fourth round: faults a troubleshooting lab stacks on one link


def test_the_wrong_cable_type(net):
    """The cable connect() picks is the one each pair of ports was seen coming up on in Packet
    Tracer 8.2; the other kind is reported. Gigabit at both ends came up on either."""
    sw, r = net.switch("SW"), net.router("R", "1841")
    pc = net.pc("PC", ip="10.0.0.10/24")
    pc["fa0"].connect(sw["fa0/1"], cable="cross")
    r["fa0/0"].connect(sw["fa0/2"])
    assert found(
        net,
        "PC.FastEthernet0 to SW.FastEthernet0/1 is a cross-over cable; "
        "Packet Tracer brings this link up only with a straight-through",
    )
    sw2 = net.switch("SW2")
    sw["fa0/3"].connect(sw2["fa0/3"], cable="straight")
    assert found(
        net,
        "SW.FastEthernet0/3 to SW2.FastEthernet0/3 is a straight-through cable; "
        "Packet Tracer brings this link up only with a cross-over",
    )
    sw["g0/1"].connect(sw2["g0/1"], cable="straight")
    assert not found(net, "SW.GigabitEthernet0/1 to SW2")


def test_a_router_port_with_no_address_facing_an_addressed_one():
    net = routing_net()
    r = net.device("R2")
    r.running_config = [ln for ln in r.running_config if ln != " ip address 10.0.12.2 255.255.255.0"]
    assert found(net, "R2.Serial0/0/0 has no IP address, but it's cabled to R1.Serial0/0/0 (10.0.12.1/24)")


def test_a_router_port_with_no_address_facing_hosts():
    net = routing_net()
    r = net.device("R4")
    r.running_config = [ln for ln in r.running_config if ln != " ip address 192.168.4.1 255.255.255.0"]
    assert found(net, "R4.FastEthernet0/0 has no IP address, but hosts are on its segment: PC1")


def test_a_missing_network_statement_is_reported_when_the_link_is_misaddressed_too():
    """Labs stack a wrong address and a missing network line on one link: report both."""
    net = routing_net()
    edit(net.device("R2"), " ip address 10.0.12.2 255.255.255.0", " ip address 10.0.13.2 255.255.255.0")
    edit(net.device("R1"), " network 10.0.0.0")
    assert found(net, "are cabled together but in different subnets")
    assert found(
        net,
        "R1.Serial0/0/0 (10.0.12.1/24) is cabled to R2, which runs RIP too, "
        "but R1's RIP network statements don't cover it",
    )


def test_rip_version_across_a_cable_even_when_the_link_is_misaddressed():
    net = routing_net()
    edit(net.device("R4"), " version 2")
    edit(net.device("R4"), " ip address 10.0.34.2 255.255.255.0", " ip address 10.0.43.2 255.255.255.0")
    assert found(
        net,
        "RIP version mismatch across the cable R3.Serial0/0/1 to R4.Serial0/0/0: R3 runs version 2, R4 runs version 1",
    )


def test_a_shut_lan_is_still_checked_for_its_network_statement():
    net = routing_net()
    edit(net.device("R5"), " network 192.168.5.0 0.0.0.255 area 10")
    net.device("R5").config(["interface fa0/1", " shutdown"])
    assert found(net, "R5.FastEthernet0/1 (192.168.5.0/24, with PC2) isn't in any of R5's OSPF network statements")


def test_a_host_with_no_gateway_on_a_lan_whose_router_port_is_misaddressed():
    net = routing_net()
    net.device("PC1").set_ip("192.168.4.10/24", "")
    edit(net.device("R4"), " ip address 192.168.4.1 255.255.255.0", " ip address 192.168.44.1 255.255.255.0")
    assert found(net, "PC1 has no default gateway, and R4 is on its LAN")


def test_a_host_in_a_vlan_no_router_serves():
    net = switching_net()
    sw1 = net.device("SW1")
    net.device("SW0").add_vlan(30)
    sw1.config(["interface fa0/3", " switchport mode access", " switchport access vlan 30"])
    net.pc("PC3", ip="192.168.30.10/24", gateway="192.168.30.1")["fa0"].connect(sw1["fa0/3"])
    assert found(
        net,
        "PC3 on SW1.FastEthernet0/3 in VLAN 30 has no router on its segment, though other VLANs on those switches do",
    )


# ---- fifth round: checks from troubleshooting labs the audit hadn't seen


def test_a_network_statement_that_matches_no_interface():
    net = routing_net()
    net.device("R2").config(["router rip", " network 192.16.20.0"])
    assert found(net, "R2: `network 192.16.20.0` under `router rip` matches none of R2's interfaces")


def test_eigrp_as_across_a_cable_even_unaddressed(net):
    a, b = net.router("A", "2911"), net.router("B", "2911")
    a["g0/0"].connect(b["g0/0"])
    a["g0/1"].address, b["g0/1"].address = "10.1.0.1/24", "10.2.0.1/24"
    a.config(["router eigrp 10", " network 10.1.0.0 0.0.0.255"])
    b.config(["router eigrp 20", " network 10.2.0.0 0.0.0.255"])
    assert found(net, "EIGRP AS differs across the cable A.GigabitEthernet0/0 to B.GigabitEthernet0/0")
    assert found(net, "once the link is addressed")


def test_two_routers_with_no_protocol_in_common(net):
    a, b = net.router("A", "2911"), net.router("B", "2911")
    a["g0/0"].connect(b["g0/0"])
    a["g0/0"].address, b["g0/0"].address = "10.0.0.1/30", "10.0.0.2/30"
    a.config(["router rip", " version 2", " network 10.0.0.0"])
    b.config(["router eigrp 1", " network 10.0.0.0 0.0.0.3"])
    assert found(net, "A.GigabitEthernet0/0 runs RIP towards B, which runs only EIGRP: they share no routing protocol")


def test_default_information_originate_with_no_default():
    net = campus_net()
    edit(net.device("R2"), "ip route 0.0.0.0 0.0.0.0 10.0.99.2", None)
    # harmless by itself (it sends nothing): a hardening note, not a fault
    assert not found(net, "R2: `default-information originate`")
    (p,) = [p for p in audit(net, hardening=True) if p.code == "PT0517"]
    assert p.severity == "note" and p.startswith("R2: `default-information originate` under `router ospf 1`")
    # what breaks is that nobody has a default: the routers without one say so, naming R2
    assert found(net, "no router has a default route; R2 has `default-information originate` but no default")


def test_a_default_route_that_stays_on_its_router_names_the_router():
    net = campus_net()
    edit(net.device("R2"), " default-information originate")
    assert found(net, "R2 has `ip route 0.0.0.0 0.0.0.0 10.0.99.2` but doesn't originate it into OSPF")


def test_redistribution_into_ospf_without_subnets():
    net = routing_net()
    edit(net.device("R3"), " redistribute rip subnets", " redistribute rip")
    assert found(net, "R3: `redistribute rip` under `router ospf 1` has no `subnets`, so subnets such as")


def test_a_host_in_a_vlan_that_exists_only_on_its_switch():
    """DHCP clients count too: a port in a VLAN created on the access switch alone."""
    net = campus_net()
    net.device("ASW").config(["interface fa0/2", " switchport access vlan 121"])  # creates VLAN 121 there
    assert found(net, "PC3 on ASW.FastEthernet0/2 in VLAN 121 has no router on its segment")


def test_a_host_cut_off_by_a_shut_uplink_and_a_pruned_trunk():
    """Two switches each joined to the router's switch and to each other: shut one uplink and
    prune the host's VLAN from the cross link, and the host has no path to its gateway."""
    net = switching_net()
    sw1, sw2 = net.device("SW1"), net.device("SW2")
    sw1["fa0/24"].connect(sw2["fa0/24"])
    for s in (sw1, sw2):
        s.config(["interface fa0/24", " switchport mode trunk", " switchport trunk native vlan 99"])
    assert audit(net) == []
    sw2.config(["interface fa0/1", " shutdown", "interface fa0/24", " switchport trunk allowed vlan 10,99"])
    assert found(net, "PC2 on SW2.FastEthernet0/2 in VLAN 20 has no router on its segment")
    assert found(net, "SW2.FastEthernet0/1 (to SW0) is shut down")


def test_a_host_left_in_vlan_1():
    net = switching_net()
    sw1 = net.device("SW1")
    for n, port in ((3, "fa0/3"), (4, "fa0/4")):
        net.pc(f"P{n}", ip=f"192.168.10.{n}/24", gateway="192.168.10.1")["fa0"].connect(sw1[port])
    sw1.config(["interface fa0/3", " switchport mode access", " switchport access vlan 10"])
    # its gateway's VLAN says which VLAN it should be in
    assert found(net, "P4 is on SW1.FastEthernet0/4 in VLAN 1, but its gateway 192.168.10.1")


def test_a_powered_off_router_comes_first():
    net = routing_net()
    net.device("R4").engine.find("POWER").text = "false"
    found_ = audit(net)
    assert found_[0] == "R4 is powered off, and it is the gateway of PC1: nothing passes through it"


def test_config_for_a_port_with_no_module(net):
    r = net.router("R", "2911")
    r.running_config = [*r.running_config[:-1], "interface Serial0/0/0", " ip address 10.0.0.1 255.255.255.252", "end"]
    assert found(net, "R has no Serial0/0/0 (no module fitted for it), but its config has `interface Serial0/0/0`")


def test_a_host_with_no_network_card_and_a_host_on_a_trunk():
    net = switching_net()
    pc = net.pc("NONIC")
    for slot in pc.slots:
        if slot.removable and slot.module is not None and slot.model and "NM" in slot.model:
            pc.remove_module(slot.path)
    if any(p.type.startswith("eCopper") for p in pc):
        pytest.skip("the PC template's NIC can't be removed here")
    assert found(net, "NONIC has no network card")


def test_a_host_on_a_trunk_port():
    net = switching_net()
    net.device("SW1").config(["interface fa0/2", " switchport mode trunk"])
    assert found(net, "PC1 is cabled to SW1.FastEthernet0/2, which is a trunk")


def test_a_shut_management_interface():
    net = campus_net()
    asw = net.device("ASW")
    asw.config(
        ["interface vlan 99", " ip address 10.10.99.3 255.255.255.0", " shutdown", "ip default-gateway 10.10.99.1"]
    )
    assert found(net, "ASW.Vlan99 (10.10.99.3/24), its management interface, is shut down")


def test_rip_auto_summary_over_a_split_network(net):
    """172.16.1.0/24 and 172.16.2.0/24 on routers joined by a 10.0.0.0 link: the classful
    172.16.0.0/16 is split, and auto-summary advertises all of it from both."""
    a, b = net.router("A", "2911"), net.router("B", "2911")
    a["g0/0"].connect(b["g0/0"])
    a["g0/0"].address, b["g0/0"].address = "10.0.0.1/30", "10.0.0.2/30"
    a["g0/1"].address, b["g0/1"].address = "172.16.1.1/24", "172.16.2.1/24"
    for r in (a, b):
        r.config(["router rip", " version 2", " network 10.0.0.0", " network 172.16.0.0"])
    assert found(net, "172.16.0.0/16 is split by other networks (")
    for r in (a, b):
        r.config(["router rip", " no auto-summary"])
    assert not found(net, "is split by other networks")


def test_nothing_saved_and_a_startup_config_that_brings_a_fault_back():
    net = routing_net()
    r1 = net.device("R1")
    start = r1.engine.find("STARTUPCONFIG")
    for line in list(start):
        start.remove(line)
    assert found(net, "R1 has nothing saved: a reload loses its whole config")
    net = routing_net()
    r1 = net.device("R1")
    import xml.etree.ElementTree as ET

    start = r1.engine.find("STARTUPCONFIG")
    old = [ln.text for ln in start]
    for line in list(start):
        start.remove(line)
    for text in old:
        if text != " network 10.0.0.0":
            ET.SubElement(start, "LINE").text = text
    assert found(net, "R1's startup-config differs from its running-config (running only: `network 10.0.0.0`")
    assert found(net, "After a reload: R1 and R2 both run RIP")


def test_a_config_register_that_skips_the_startup_config():
    net = routing_net()
    net.device("R1").engine.find("CONFIG_REGISTER").text = str(0x2142)
    assert found(net, "R1's config register is 0x2142, not 0x2102: 0x2142 ignores the startup-config at boot")


def test_rip_auto_summary_with_two_routers_sharing_one_subnet_of_the_major(net):
    """Found by a held-out lab: two routers on one /30 of 200.100.4.0/24 (and one of them with
    `no auto-summary`) were called a split network. They share a subnet, so it isn't split."""
    a, b = net.router("Tuam", "2911"), net.router("Athlone", "2911")
    a["g0/0"].connect(b["g0/0"])
    a["g0/0"].address, b["g0/0"].address = "200.100.4.1/30", "200.100.4.2/30"
    a["g0/1"].address, b["g0/1"].address = "200.100.4.65/26", "10.9.9.1/24"
    a.config(["router rip", " version 2", " network 200.100.4.0"])
    b.config(["router rip", " version 2", " network 200.100.4.0", " network 10.0.0.0", " no auto-summary"])
    assert not found(net, "is split by other networks")


def test_rip_version_1_over_a_split_network_says_version_1_not_auto_summary(net):
    """Found by a held-out lab: a v1 router with `no auto-summary` was told it lacked `no
    auto-summary`. Version 1 always summarises, so in a file where every router runs version 1
    the finding names version 1 and asks for `version 2`."""
    a, b = net.router("A", "2911"), net.router("B", "2911")
    a["g0/0"].connect(b["g0/0"])
    a["g0/0"].address, b["g0/0"].address = "10.0.0.1/30", "10.0.0.2/30"
    a["g0/1"].address, b["g0/1"].address = "172.16.1.1/24", "172.16.2.1/24"
    for r in (a, b):
        r.config(["router rip", " network 10.0.0.0", " network 172.16.0.0", " no auto-summary"])
    text = "\n".join(audit(net))
    assert (
        "172.16.0.0/16 is split by other networks (A | B), and A, B run RIP version 1, which always summarises" in text
    )
    assert "no `no auto-summary`" not in text
    p = next(p for p in audit(net) if "run RIP version 1" in p)
    assert p.code == "PT0604"
    assert any("version 2" in h for h in p.help)


def test_rip_version_1_with_no_auto_summary_beside_version_2_is_the_version_mismatch(net):
    """r5d brief: a router with `no auto-summary` that merely runs version 1, next to one on
    version 2, is reported as the version mismatch, not as a split network as well."""
    a, b = net.router("A", "2911"), net.router("B", "2911")
    a["g0/0"].connect(b["g0/0"])
    a["g0/0"].address, b["g0/0"].address = "10.0.0.1/30", "10.0.0.2/30"
    a["g0/1"].address, b["g0/1"].address = "172.16.1.1/24", "172.16.2.1/24"
    a.config(["router rip", " network 10.0.0.0", " network 172.16.0.0", " no auto-summary"])
    b.config(["router rip", " version 2", " network 10.0.0.0", " network 172.16.0.0", " no auto-summary"])
    assert not found(net, "is split by other networks")
    assert found(net, "RIP version mismatch on A.GigabitEthernet0/0 and B.GigabitEthernet0/0")


def test_rip_split_needs_another_network_between_the_pieces(net):
    """Two routers whose shared /30 of the major network has mismatched masks (or isn't in a
    `network` statement) still sit on one piece; and pieces nothing else connects aren't split
    "by other networks"."""
    a, b = net.router("A", "2911"), net.router("B", "2911")
    a["g0/0"].connect(b["g0/0"])
    a["g0/0"].address, b["g0/0"].address = "172.16.0.1/30", "172.16.0.2/29"
    a["g0/1"].address, b["g0/1"].address = "172.16.1.1/24", "172.16.2.1/24"
    a["g0/2"].address, b["g0/2"].address = "192.168.1.1/24", "192.168.2.1/24"
    for r in (a, b):
        r.config(["router rip", " version 2", " network 10.0.0.0", " network 172.16.0.0"])
    assert not found(net, "is split by other networks")


def test_rip_split_pieces_with_nothing_between_them_are_not_split(net):
    a, b = net.router("A", "2911"), net.router("B", "2911")
    a["g0/1"].address, b["g0/1"].address = "172.16.1.1/24", "172.16.2.1/24"
    a["g0/0"].address, b["g0/0"].address = "10.1.0.1/24", "10.2.0.1/24"
    for r in (a, b):
        r.config(["router rip", " version 2", " network 10.0.0.0", " network 172.16.0.0"])
    assert not found(net, "is split by other networks")


def test_rip_split_is_judged_by_cabling_when_the_links_between_are_broken(net):
    """Found by a held-out lab: A - B - C - D - E on serials in 200.100.x, 172.20.1.0/24 on A
    and 172.20.2.0/24 on E, with the A-B and D-E links misaddressed. The split stands: the
    cables join the pieces only through other networks."""
    r = [net.router(n, "1841+WIC-2T") for n in "ABCDE"]
    addrs = [
        ("200.100.1.1/30", "200.100.1.6/30"),
        ("200.100.2.1/30", "200.100.2.2/30"),
        ("200.100.3.1/30", "200.100.3.2/30"),
        ("200.100.4.1/30", "200.100.4.9/30"),
    ]
    for k, (x, y) in enumerate(addrs):
        r[k]["s0/0/1"].connect(r[k + 1]["s0/0/0"])
        r[k]["s0/0/1"].address, r[k + 1]["s0/0/0"].address = x, y
    r[0]["fa0/0"].address, r[4]["fa0/0"].address = "172.20.1.1/24", "172.20.2.1/24"
    r[0].config(["router rip", " version 2", " network 200.100.1.0", " network 172.20.0.0"])
    for k in (1, 2, 3):
        r[k].config(
            ["router rip", " version 2", f" network 200.100.{k}.0", f" network 200.100.{k + 1}.0", " no auto-summary"]
        )
    r[4].config(["router rip", " network 200.100.4.0", " network 172.20.0.0"])
    # E runs version 1 and lacks `no auto-summary` too: both are named for the missing line
    assert found(net, "172.20.0.0/16 is split by other networks (A | E), and A, E run RIP with auto-summary on")
    assert not found(net, "run RIP version 1, which")


# ---- one finding per cause


def test_one_wrong_host_address_is_one_error_with_notes():
    """A host given its neighbour's address in another subnet: duplicate, cable in two
    subnets, gateway outside: one error, the rest as notes."""
    net = routing_net()
    pc0 = net.device("PC0")
    pc0.set_ip("192.168.4.10/24")  # PC1's address, behind R1, keeping its old gateway (a file can)
    pc0.engine.find("GATEWAY").text = "192.168.1.1"
    found_ = [p for p in audit(net) if "PC0" in p.devices]
    assert [p.code for p in found_] == ["PT0104"]
    assert any(n.startswith("also: ") and "in different subnets" in n for n in found_[0].notes)


def test_a_switch_that_differs_from_every_neighbour_is_one_error():
    net = switching_net()
    net.device("SW0").config(["vtp domain OTHER"])
    (p,) = [p for p in audit(net) if p.code == "PT0312"]
    assert p.notes[0] == "SW0 differs from all 2 of its neighbours here"
    assert any(n.startswith("also: VTP domain mismatch") for n in p.notes)
    vtp = [(e.device, e.line) for e in p.evidence]
    assert ("SW0", "vtp domain OTHER") in vtp and ("SW1", "vtp domain LAB") in vtp


def rip_chain(versions):
    """Routers in a line over /30s, each with a /24 LAN, RIP with the given versions."""
    net = pktlib.new(seed=11)
    names = [chr(ord("A") + k) for k in range(len(versions))]
    r = [net.router(n, "2911") for n in names]
    for k in range(len(r) - 1):
        r[k]["g0/1"].connect(r[k + 1]["g0/0"])
        r[k]["g0/1"].address, r[k + 1]["g0/0"].address = f"10.0.{k}.1/30", f"10.0.{k}.2/30"
    for k, (router, v) in enumerate(zip(r, versions, strict=True)):
        router["g0/2"].address = f"192.168.{k}.1/24"
        version = [" version 2"] if v == 2 else []
        router.config(["router rip", *version, " network 10.0.0.0", f" network 192.168.{k}.0", " no auto-summary"])
    return net


def test_rip_version_blames_the_version_1_routers_not_the_odd_one_out():
    """Found by a held-out lab: A (v1) - B (v2) - C (v1). A vote blamed B, the one router
    that's right. Version 2 is the right value, so A and C are the culprits."""
    net = rip_chain([1, 2, 1])
    (p,) = [p for p in audit(net) if p.code == "PT0601"]
    assert p.devices == ("A", "C")
    assert p.help == ["on A, C: router rip / version 2"]
    assert not any("B differs" in n for n in p.notes)
    assert len(p.folded) == 1 and "C runs version 1" in p.folded[0]


def test_one_rip_version_1_router_is_named_in_the_help():
    net = rip_chain([2, 1])
    (p,) = [p for p in audit(net) if p.code == "PT0601"]
    assert p.devices == ("B",) and p.help == ["on B: router rip / version 2"]


def test_no_vote_when_the_neighbours_disagree_with_each_other():
    """A (AS 1) - B (AS 2) - C (AS 3): no clear odd one out, so each link is its own finding."""
    net = pktlib.new(seed=12)
    a, b, c = (net.router(n, "2911") for n in "ABC")
    a["g0/1"].connect(b["g0/0"])
    b["g0/1"].connect(c["g0/0"])
    a["g0/1"].address, b["g0/0"].address = "10.0.0.1/30", "10.0.0.2/30"
    b["g0/1"].address, c["g0/0"].address = "10.0.1.1/30", "10.0.1.2/30"
    for r, asn in ((a, 1), (b, 2), (c, 3)):
        r.config([f"router eigrp {asn}", " network 10.0.0.0"])
    ps = [p for p in audit(net) if p.code in ("PT0801", "PT0803")]
    assert len(ps) == 2 and not any(p.folded for p in ps)
    net = pktlib.new(seed=12)
    a, b, c = (net.router(n, "2911") for n in "ABC")
    a["g0/1"].connect(b["g0/0"])
    b["g0/1"].connect(c["g0/0"])
    a["g0/1"].address, b["g0/0"].address = "10.0.0.1/30", "10.0.0.2/30"
    b["g0/1"].address, c["g0/0"].address = "10.0.1.1/30", "10.0.1.2/30"
    for r, asn in ((a, 1), (b, 2), (c, 1)):
        r.config([f"router eigrp {asn}", " network 10.0.0.0"])
    (p,) = [p for p in audit(net) if p.code in ("PT0801", "PT0803")]
    assert p.notes[0] == "B differs from all 2 of its neighbours here" and len(p.folded) == 1


def test_plain_and_json_list_every_grouped_fault():
    from pktlib._diag import render_json, render_plain

    net = rip_chain([1, 2, 1])
    ps = audit(net)
    under = sum(len(p.folded) for p in ps)
    assert under >= 1
    plain = render_plain(ps, "lab.pkt")
    rows = [ln for ln in plain.splitlines() if ln.startswith("  x ")]
    assert len(rows) == len(ps) + under
    assert any("C runs version 1" in ln and "[grouped under PT0601:" in ln for ln in rows)
    assert plain.splitlines()[-1] == f"{len(ps) + under} problem(s) in lab.pkt ({len(ps)} after grouping)"
    objs = [json.loads(ln) for ln in render_json(ps, "lab.pkt").splitlines()]
    assert len(objs) == len(ps) + under
    grouped = [o for o in objs if o["grouped_under"]]
    assert len(grouped) == under and all(o["evidence"] for o in grouped if o["code"] == "PT0601")


def test_a_host_whose_subnet_differs_from_the_rest_of_its_lan():
    net = switching_net()
    sw1 = net.device("SW1")
    for port in ("fa0/3", "fa0/4", "fa0/5"):
        sw1.config([f"interface {port}", " switchport mode access", " switchport access vlan 10"])
    net.pc("P3", ip="192.168.10.3/24", gateway="192.168.10.1")["fa0"].connect(sw1["fa0/3"])
    net.pc("P4", ip="192.168.10.4/24", gateway="192.168.10.1")["fa0"].connect(sw1["fa0/4"])
    net.pc("P5", ip="192.168.11.5/24")["fa0"].connect(sw1["fa0/5"])
    assert found(net, "P5 is in 192.168.11.0/24, but the other hosts on its LAN (P3, P4, PC1) are in 192.168.10.0/24")


def test_ospf_area_across_a_cable_with_broken_addresses():
    net = routing_net()
    r5 = net.device("R5")
    edit(r5, " ip address 10.0.35.2 255.255.255.0", " ip address 10.0.53.2 255.255.255.0")
    edit(r5, " network 10.0.35.0 0.0.0.255 area 10", " network 10.0.53.0 0.0.0.255 area 0")
    assert found(net, "OSPF area differs across the cable R3.FastEthernet0/0 to R5.FastEthernet0/0")


# ---- round 5e: faults the Seamus-style practice labs still hid (r5d's "still missed" list)


def _stick(net, *, pc_port="fa0/3", pc_vlan=None):
    """R1 on a stick to SW (VLANs 10 and 20), PC10 in VLAN 10 on fa0/2, and PC on `pc_port`."""
    r, sw = net.router("R1", "2911"), net.switch("SW")
    r["g0/0"].connect(sw["g0/1"])
    r.config(["interface g0/0", " no shutdown"])
    for v in (10, 20):
        r.config([f"interface g0/0.{v}", f" encapsulation dot1Q {v}", f" ip address 192.168.{v}.1 255.255.255.0"])
    sw.config(["vlan 10", "vlan 20", "interface g0/1", " switchport mode trunk"])
    sw.config(["interface fa0/2", " switchport mode access", " switchport access vlan 10"])
    net.pc("PC10", ip="192.168.10.10/24", gateway="192.168.10.1")["fa0"].connect(sw["fa0/2"])
    if pc_vlan is not None:
        sw.config([f"interface {pc_port}", " switchport mode access", f" switchport access vlan {pc_vlan}"])
    net.pc("PC", ip="192.168.10.11/24", gateway="192.168.10.1")["fa0"].connect(sw[pc_port])
    return net


def test_a_host_on_a_vlan_1_port_with_another_vlans_address(net):
    """r5d family 1 (broken-6 Admin-2, RS-Lab PC-3): a host cabled to a port left in VLAN 1
    while its address is VLAN 10's. Said even when another fault on the segment would have
    hidden the older "every other host has a VLAN" check."""
    _stick(net)
    net.device("R1").config(["interface g0/0.10", " ip address 192.168.1.1 255.255.255.0"])  # a fault nearby
    assert found(
        net,
        "PC is on SW.FastEthernet0/3, which has no VLAN set (VLAN 1), but its address 192.168.10.11 is in "
        "192.168.10.0/24, VLAN 10's subnet",
    )
    assert next(p for p in audit(net) if p.startswith("PC is on")).code == "PT0327"


def test_a_host_in_vlan_1_is_fine_where_vlan_1_has_its_subnet(net):
    """A flat LAN (router port untagged, everything in VLAN 1) and a host whose port says its
    VLAN aren't the VLAN 1 fault."""
    r, sw = net.router("R1", "2911"), net.switch("SW")
    r["g0/0"].connect(sw["g0/1"])
    r["g0/0"].address = "192.168.10.1/24"
    net.pc("PC", ip="192.168.10.11/24", gateway="192.168.10.1")["fa0"].connect(sw["fa0/3"])
    assert not found(net, "has no VLAN set")
    assert not found(_stick(pktlib.new(seed=1), pc_vlan=10), "has no VLAN set")


def test_a_host_mask_that_leaves_no_neighbour(net):
    """r5d family 2 (6routerBroken PC1): a /30 host behind an unaddressed router port, no
    gateway: nothing holds the one other address its mask allows."""
    r, sw = net.router("R1", "2911"), net.switch("SW")
    r["g0/0"].connect(sw["g0/1"])
    net.pc("PC1", ip="192.168.1.10/30")["fa0"].connect(sw["fa0/2"])
    p = next(p for p in audit(net) if p.startswith("PC1's mask"))
    assert p.startswith("PC1's mask 255.255.255.252 (/30) leaves room for only 192.168.1.9 besides itself")
    assert p.code == "PT1009"


def test_a_host_on_a_30_with_its_gateway_is_fine(net):
    r = net.router("R1", "2911")
    r["g0/0"].address = "192.168.1.9/30"
    r["g0/0"].connect(net.pc("PC1", ip="192.168.1.10/30", gateway="192.168.1.9")["fa0"])
    assert not found(net, "leaves room")


def _serial_pair(net, a_ip, b_ip):
    a, b = net.router("A", "1841+WIC-2T"), net.router("B", "1841+WIC-2T")
    a["s0/0/0"].connect(b["s0/0/0"])
    if a_ip:
        a["s0/0/0"].address = a_ip
    if b_ip:
        b["s0/0/0"].address = b_ip
    return a, b


def test_ospf_area_differs_where_one_end_has_no_address_yet(net):
    """r5d family 3 (broken-2 Bandon, broken-5 Navan): the area typo hides behind a link fault.
    The unaddressed end is judged by the area its own statements give the link's subnet."""
    a, b = _serial_pair(net, "10.0.0.1/30", None)
    a.config(["router ospf 1", " network 10.0.0.0 0.0.0.3 area 0"])
    b.config(["router ospf 1", " network 10.0.0.0 0.0.0.3 area 1"])
    assert found(
        net,
        "OSPF area differs across the cable B.Serial0/0/0 to A.Serial0/0/0: A has 10.0.0.0/30 in area 0, but "
        "B's OSPF statements put it in area 1 (B.Serial0/0/0 has no address in it yet)",
    )
    net = pktlib.new(seed=1)
    a, b = _serial_pair(net, "10.0.0.1/30", None)
    for r in (a, b):
        r.config(["router ospf 1", " network 10.0.0.0 0.0.0.3 area 0"])
    assert not found(net, "OSPF area differs")


def test_a_host_with_ip_settings_but_no_cable(net):
    """r5d family 4 (broken-3 LK-2, its switch port swapped for a fibre card): the host is
    set up but nothing connects it."""
    sw = net.switch("SW")
    net.pc("PC1", ip="192.168.10.11/24")["fa0"].connect(sw["fa0/1"])
    net.pc("PC2", ip="192.168.10.12/24")
    net.pc("Spare")
    p = next(p for p in audit(net) if "no cable" in p)
    assert p == "PC2 has IP settings (192.168.10.12/24) but no cable; the rest of 192.168.10.0/24 is cabled to SW"
    assert p.code == "PT1010"
    assert not found(net, "Spare")


def _cardless(net, e_nets):
    w, e = net.router("W", "1841+WIC-2T"), net.router("E", "1841")
    w["s0/0/1"].address = "172.30.2.1/30"
    w["fa0/0"].address, e["fa0/0"].address = "172.31.4.1/24", "172.31.5.1/24"
    w.config(["router rip", " version 2", " network 172.30.0.0", " network 172.31.0.0", " no auto-summary"])
    e.config(["router rip", " version 2", *(f" network {n}" for n in e_nets), " no auto-summary"])
    return net


def test_a_router_missing_its_serial_card(net):
    """r5d family 4 (broken-4 Enniscorthy, no HWIC-2T): no serial port, a RIP statement that
    matches nothing here, and a serial port in that network waiting on another router."""
    _cardless(net, ["172.30.0.0", "172.31.0.0"])
    p = next(p for p in audit(net) if p.startswith("E has no serial port"))
    assert "covers W.Serial0/0/1 (172.30.2.1/30), which has no cable" in p
    assert p.code == "PT0210"
    assert not found(_cardless(pktlib.new(seed=1), ["172.31.0.0"]), "has no serial port")


def _eigrp_chain(net, names, links):
    rs = {n: net.router(n, "2811") for n in names}

    def free(r):
        return r["fa0/1"] if r["fa0/0"].link else r["fa0/0"]

    for x, y in links:
        free(rs[x]).connect(free(rs[y]))
    for r in rs.values():
        r.config(["router eigrp 1", " network 10.0.0.0", " no auto-summary"])
    return rs


def test_eigrp_stub_on_a_transit_router(net):
    """r5d family 5 (broken-3 Donegal): A - B - C with B a stub: C reaches A only through B."""
    rs = _eigrp_chain(net, "ABC", [("A", "B"), ("B", "C")])
    rs["B"].config(["router eigrp 1", " eigrp stub"])
    p = next(p for p in audit(net) if "eigrp stub" in p)
    assert p.startswith("B has `eigrp stub` under `router eigrp 1`, but it sits between EIGRP routers: A reaches")
    assert p.code == "PT0804"


def test_eigrp_stub_on_a_dual_homed_branch_is_fine(net):
    """The stub design itself: S cabled to two hubs that are cabled to each other."""
    rs = _eigrp_chain(net, "ABS", [("A", "B"), ("A", "S"), ("B", "S")])
    rs["S"].config(["router eigrp 1", " eigrp stub"])
    assert not found(net, "sits between EIGRP routers")


def test_a_serial_link_wider_than_the_rest(net):
    """r5d family 6 (5routerBroken Castlebar): both ends /24 with one address between them,
    where the other serial links are /30. The ends agree, so no subnet check sees it."""
    r = [net.router(n, "1841+WIC-2T") for n in "ABCD"]
    for k in range(3):
        r[k]["s0/0/1"].connect(r[k + 1]["s0/0/0"])
    r[0]["s0/0/1"].address, r[1]["s0/0/0"].address = "10.0.1.1/24", "10.0.1.1/24"
    r[1]["s0/0/1"].address, r[2]["s0/0/0"].address = "10.0.2.1/30", "10.0.2.2/30"
    r[2]["s0/0/1"].address, r[3]["s0/0/0"].address = "10.0.3.1/30", "10.0.3.2/30"
    p = next(p for p in audit(net) if "on a serial link" in p)
    assert p.startswith("A.Serial0/0/1 (10.0.1.1/24) and B.Serial0/0/0 (10.0.1.1/24) are both /24 on a serial link")
    assert p.code == "PT0111"
    for k, x in ((1, "s0/0/1"), (2, "s0/0/0"), (2, "s0/0/1"), (3, "s0/0/0")):
        r[k][x].address = r[k][x].address.replace("/30", "/24")
    assert not found(net, "on a serial link")
