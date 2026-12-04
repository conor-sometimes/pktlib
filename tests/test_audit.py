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
    for name, key in (("R3", "ATU2026"), ("R5", "atu2026")):
        net.device(name).config(
            ["interface fa0/0", " ip ospf authentication message-digest", f" ip ospf message-digest-key 1 md5 {key}"]
        )
    assert found(net, "OSPF MD5 keys differ on R3.FastEthernet0/0 and R5.FastEthernet0/0")
    edit(net.device("R5"), " ip ospf message-digest-key 1 md5 atu2026", " ip ospf message-digest-key 1 md5 ATU2026")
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
