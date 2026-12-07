# ruff: noqa: E501  (sample sentences are long)
"""Audit codes and the compiler-style report: every check has a code, the codes are unique
and documented, and the renderers print what they should."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import pktlib
from pktlib._codes import CODES, FAMILIES, GENERIC, classify, markdown
from pktlib._diag import render_json, render_plain, render_pretty

from .test_audit import edit, switching_net

DOC = Path(__file__).parents[1] / "docs" / "audit-codes.md"

# One sentence per code, as the checks write them (from the tests' own networks)
SAMPLES = {
    "PT0101": "R1.GigabitEthernet0/0: 10.0.0.300/24 isn't an IPv4 address and mask",
    "PT0102": "R.GigabitEthernet0/0: 10.0.0.0 is the network address of 10.0.0.0/24; Packet Tracer drops it, so the port has no address",
    "PT0103": "R1.GigabitEthernet0/2: 10.0.0.130/25 overlaps GigabitEthernet0/1's subnet; Packet Tracer drops it, so the port has no address",
    "PT0104": "10.0.0.5 is on more than one port: A.FastEthernet0, B.FastEthernet0",
    "PT0105": "MAC 0001.0002.0003 is used by more than one device: A.FastEthernet0, B.FastEthernet0",
    "PT0106": "IPv6 link-local FE80::1 is on more than one device: R1.GigabitEthernet0/0, R2.GigabitEthernet0/0",
    "PT0107": "R1.Serial0/0/0 (10.0.12.0/24) and R2.Serial0/0/0 (10.0.13.0/24) are cabled together but in different subnets",
    "PT0108": "P.FastEthernet0 is cabled but has no IP",
    "PT0109": "R2.Serial0/0/0 has no IP address, but it's cabled to R1.Serial0/0/0 (10.0.12.1/24)",
    "PT0110": "R.FastEthernet0/0 has no IP address, but hosts are on its segment: PC",
    "PT0201": "R1.Serial0/0/0 is cabled but shut down",
    "PT0202": "R1.Serial0/0/0 is the DCE end with no clock rate",
    "PT0203": "AC.Port 0 (PT-REPEATER-NM-1CGE) only links to gigabit ports, not P.FastEthernet0; fit PT-REPEATER-NM-1CFE instead",
    "PT0204": "PC.FastEthernet0 to SW.FastEthernet0/1 is a cross-over cable; Packet Tracer brings this link up only with a straight-through",
    "PT0205": "Serial encapsulation mismatch: R3.Serial0/0/1 is HDLC, R4.Serial0/0/0 is PPP (HDLC when not set)",
    "PT0206": "A cable can't be followed: PC has no port Ethernet9 (has FastEthernet0, Bluetooth)",
    "PT0207": "R1.GigabitEthernet0/0.30 (VLAN 30, 192.168.30.1/24) is on GigabitEthernet0/0, which has no cable",
    "PT0301": "SW0.FastEthernet0/2 is a trunk but SW2.FastEthernet0/1, at the other end of its cable, is an access port",
    "PT0302": "A.FastEthernet0/1 (access, VLAN 10) and B.FastEthernet0/1 (access, VLAN 20) are cabled together",
    "PT0303": "Native VLAN mismatch on the trunk SW0.FastEthernet0/1 (native 99) to SW1.FastEthernet0/1 (native 1)",
    "PT0304": "Native VLAN mismatch on R1.GigabitEthernet0/1 (`encapsulation dot1Q 10 native`) to SW0.GigabitEthernet0/1 (native 99)",
    "PT0305": "R1.GigabitEthernet0/0.99 expects VLAN 99 tagged (`encapsulation dot1Q 99`), but DSW.GigabitEthernet0/1 has native VLAN 99, which it sends untagged",
    "PT0306": "R1.GigabitEthernet0/1 has dot1Q sub-interfaces (VLAN 10, 20) but SW0.GigabitEthernet0/1 is an access port",
    "PT0307": "SW0.FastEthernet0/2 (`switchport trunk allowed vlan 1,10,99`) leaves out VLAN 20, which is used on both sides of its cable to SW2.FastEthernet0/1: R1.GigabitEthernet0/1.20, SW2.FastEthernet0/2",
    "PT0308": "DSW has no VLAN 30 in its VLAN database, but VLAN 30 is used on both sides of it (ASW.FastEthernet0/3, R1.GigabitEthernet0/0.30)",
    "PT0309": "SW2.FastEthernet0/2 is in VLAN 20, which isn't in the VLAN database of SW0, the VTP server for domain 'LAB'",
    "PT0310": "SW2.FastEthernet0/3 is in VLAN 40, which isn't in SW2's own VLAN database (it's VTP transparent)",
    "PT0311": "R1.GigabitEthernet0/0.10 tags VLAN 10, which isn't in the VLAN database of any switch behind SW1.GigabitEthernet0/1",
    "PT0312": "VTP domain mismatch across the trunk SW0.FastEthernet0/1 to SW1.FastEthernet0/1: SW0 is in 'LAB', SW1 in 'lab'",
    "PT0313": "VTP password mismatch across the trunk SW0.FastEthernet0/2 to SW2.FastEthernet0/1: SW0 has 'pw', SW2 'secret'",
    "PT0314": "SW1's config says `vtp mode client`, but the VTP mode saved for it (the one Packet Tracer runs) is transparent",
    "PT0315": "SW0.FastEthernet0/1 and SW1.FastEthernet0/1 are both `switchport mode dynamic auto`: neither end asks for a trunk",
    "PT0316": "SW0.FastEthernet0/2 is a trunk with `switchport nonegotiate` (no DTP), but SW2.FastEthernet0/1 is `switchport mode dynamic desirable`, which waits for DTP to make it a trunk",
    "PT0317": "SW1.FastEthernet0/2 has port security for 0001.0002.0003 (maximum 1, violation shutdown), but PC1 on its cable is 0002.3956.F680",
    "PT0318": "PC1 is on SW1.FastEthernet0/1 in VLAN 1, but its gateway 192.168.10.1 (R1.GigabitEthernet0/0.10) is in VLAN 10",
    "PT0319": "PC3 on SW1.FastEthernet0/3 in VLAN 30 has no router on its segment, though other VLANs on those switches do",
    "PT0320": "MLS has no `ip routing`, but PC10, PC20 use its interfaces as their gateway",
    "PT0321": "MLS.FastEthernet0/2 has `ip address` but is a switchport (no `no switchport`)",
    "PT0322": "MLS.FastEthernet0/1 is a routed port (`no switchport`), but SW.FastEthernet0/1 at the other end is a trunk",
    "PT0323": "ASW: `ip default-gateway 10.10.98.1` is outside its management subnet (10.10.99.0/24)",
    "PT0324": "ASW: `ip default-gateway 10.10.99.14`: no device in the file has 10.10.99.14",
    "PT0401": "SW1.FastEthernet0/1 has `spanning-tree bpduguard enable` but is cabled to SW0.FastEthernet0/1, a switch, which sends BPDUs",
    "PT0402": "EtherChannel mismatch: DSW.FastEthernet0/23, FastEthernet0/24 `channel-group 1 mode passive` and ASW.FastEthernet0/23, FastEthernet0/24 `channel-group 1 mode passive`: two LACP passive ends never start the negotiation",
    "PT0403": "DSW.FastEthernet0/24 is in `channel-group 1 mode active`, but ASW.FastEthernet0/24 at the other end of its cable is in no channel-group",
    "PT0404": "DSW.FastEthernet0/23 differs from its Port-channel1: native VLAN 99 against 1",
    "PT0501": "R1 has 3 networks but no routing protocol or static route",
    "PT0502": "R1: `ip route 0.0.0.0 0.0.0.0 10.9.9.9`: next hop 10.9.9.9 isn't in any of R1's subnets",
    "PT0503": "R4: `ip route 192.168.5.0 255.255.255.128 192.168.4.254`: no device in the file has the next hop 192.168.4.254",
    "PT0504": "R2: `ip route 192.168.4.0 255.255.255.0 10.0.12.1` sends 192.168.4.0/24 to R1, which can only reach it back through R2 (it's on R4)",
    "PT0505": "R3: `ip route 10.10.0.0 255.255.0.0 GigabitEthernet0/1` sends 10.10.0.0/16 out GigabitEthernet0/1, but no router is on that segment (10.30.0.0/24, with FILES) to take it",
    "PT0506": "R1 and R2 both run RIP and share 10.0.12.0/24, but R1's RIP network statements don't cover R1.Serial0/0/0 (10.0.12.1)",
    "PT0507": "R1.Serial0/0/0 (10.0.12.1/24) is cabled to R2, which runs RIP too, but R1's RIP network statements don't cover it",
    "PT0508": "R4.FastEthernet0/0 (192.168.44.0/24, with PC1) isn't in any of R4's RIP network statements, so R4 doesn't advertise it",
    "PT0509": "R1.Serial0/0/0 is a passive-interface under `router rip`, but R2 runs RIP on the other end (10.0.12.0/24)",
    "PT0510": "R3.Serial0/0/0 has `ip access-group 101 in`, and ACL 101 doesn't permit RIP from R2 (udp 520 to 224.0.0.9 from 10.0.23.1)",
    "PT0511": "R3 redistributes OSPF into RIP but not RIP into OSPF (no `redistribute rip` under `router ospf 1`)",
    "PT0512": "R3: `redistribute ospf 1` under `router rip` has no metric, and no default-metric is set",
    "PT0513": "R3: `redistribute ospf 10 metric 1` under `router rip`, but R3 has no `router ospf 10` (it has: `router ospf 1`)",
    "PT0514": "R1.GigabitEthernet0/1.20 has `ip access-group V20 in`, and ACL V20 permits ICMP echo but not echo-reply from 192.168.20.10 to 192.168.10.10: pings one way get no answer the other",
    "PT0601": "RIP version mismatch across the cable R3.Serial0/0/1 to R4.Serial0/0/0: R3 runs version 2, R4 runs version 1 (no `version 2`)",
    "PT0602": "R3: `redistribute ospf 1 metric 15` under `router rip` starts those routes at 15 hops, and RIP counts 16 as unreachable",
    "PT0701": "OSPF area mismatch on R3.FastEthernet0/0 and R5.FastEthernet0/0 (10.0.35.0/24): R3 has it in area 10, R5 in area 0",
    "PT0702": "OSPF timers differ on R3.FastEthernet0/0 and R5.FastEthernet0/0 (10.0.35.0/24): R3 hello 10 dead 40, R5 hello 5 dead 20",
    "PT0703": "OSPF authentication differs on R3.FastEthernet0/0 and R5.FastEthernet0/0 (10.0.35.0/24): R3 message-digest, R5 none",
    "PT0704": "OSPF MD5 keys differ on R3.FastEthernet0/0 and R5.FastEthernet0/0 (10.0.35.0/24): R3 has key 1 'LabKey', R5 key 1 'labkey'",
    "PT0705": "OSPF area 1 is normal on R2 but stub on R3, across R2.GigabitEthernet0/1 and R3.GigabitEthernet0/0 (10.0.23.0/30): `area 1 stub` has to be on both",
    "PT0706": "OSPF area 0 is in 2 pieces that no area 0 link joins: R1, R2 | R3",
    "PT0707": "OSPF router-id 1.1.1.1 is on more than one router: A, B",
    "PT0801": "EIGRP AS mismatch on A.GigabitEthernet0/0 and B.GigabitEthernet0/0 (10.1.1.0/30): A runs AS 10, B AS 20",
    "PT0802": "EIGRP K-values differ on A.GigabitEthernet0/0 and B.GigabitEthernet0/0 (10.1.1.0/30): A `metric weights 0 1 0 1 0 0`, B `0 2 0 1 0 0`",
    "PT0901": "R1: DHCP pool STUDENTS (10.10.20.0/24) has `default-router 10.10.30.1`, outside the pool's network",
    "PT0902": "R1: DHCP pool STUDENTS has `default-router 10.10.20.254`, which no device has (R1.GigabitEthernet0/0.20 is 10.10.20.1)",
    "PT0903": "R1: `ip dhcp excluded-address` covers every address of DHCP pool STAFF (10.10.10.0/24), so it has nothing to lease",
    "PT0904": "PC1 has the static address 10.10.10.11, which R1's DHCP pool STAFF can lease (it isn't excluded)",
    "PT0905": "R1.GigabitEthernet0/0.30 (10.10.30.0/24) has DHCP clients (PC3 on ASW.FastEthernet0/2 in VLAN 30) but no DHCP pool for that subnet and no `ip helper-address`",
    "PT0906": "R2: DHCP pool STUDENTS is for 10.10.20.0/24, which none of R2's interfaces is in and no `ip helper-address` relays to",
    "PT1001": "P1 has no default gateway",
    "PT1002": "A's gateway 10.0.0.1 isn't any router's address",
    "PT1003": "PC1's gateway 10.0.1.1 is outside 10.0.0.0/24",
    "PT1004": "PC0.FastEthernet0 is 192.168.1.10/16 (192.168.0.0/16) but its gateway R1.FastEthernet0/0 is 192.168.1.1/24 (192.168.1.0/24)",
    "PT1005": "R1.GigabitEthernet0/1.10 is shut down, and PC1 uses it (192.168.10.1) as its gateway",
    "PT1101": "R1: `password cisco` under `line vty 0 4` is dropped by Packet Tracer 8.2 on a reload: it's shorter than `security passwords min-length 10`",
    "PT1201": "S3.FastEthernet0/1 is a trunk but still has `switchport access vlan 30`: a port is access or trunk, not both",
    "PT1202": "DSW.Port-channel1 is a trunk without `switchport nonegotiate`, so DTP is on",
    "PT1203": "R1: `line vty 0 4` has no `transport input ssh`, so it takes Telnet as well as SSH",
    "PT1205": "SW7.GigabitEthernet0/2 is a trunk but has no cable: an unused port should be an access port, shut down",
    "PT1204": "R2: `router rip` runs version 2 with auto-summary on (no `no auto-summary`), and R2.Serial0/0/0 is a subnet that it summarises",
    "PT1301": "R1 has no route to 192.168.4.0/24 (pings PC0 to PC1 stop there)",
    "PT1302": "Pings PC0 to PC1 loop: R1 -> R2 -> R1",
    "PT1303": "R2: `ip route 0.0.0.0 0.0.0.0 GigabitEthernet0/1`: nothing on R2.GigabitEthernet0/1's segment (10.0.23.0/30) is in 0.0.0.0/0 or routes it elsewhere (pings FILES to WEB, PC1 to WEB, PC2 to WEB and 2 more stop there)",
    "PT1304": "PC1 can't reach its gateway 10.0.0.1 (pings PC1 to PC2)",
    "PT1305": "PC1 and PC2 share 10.0.0.0/24 but not a layer 2 segment (pings PC1 to PC2)",
    "PT1404": "After a reload: R1 and R2 both run RIP and share 10.0.12.0/24, but R1's RIP network statements don't cover R1.Serial0/0/0 (10.0.12.1)",
    "PT0208": "R4 is powered off, and it is the gateway of PC1: nothing passes through it",
    "PT0209": "R has no Serial0/0/0 (no module fitted for it), but its config has `interface Serial0/0/0` with settings that go nowhere",
    "PT0515": "R2: `network 192.16.20.0` under `router rip` matches none of R2's interfaces",
    "PT0516": "A.GigabitEthernet0/0 runs RIP towards B, which runs only EIGRP: they share no routing protocol on this cable",
    "PT0517": "R2: `default-information originate` under `router ospf 1`, but R2 has no default route to send (and no `always`)",
    "PT0518": "R2 has `ip route 0.0.0.0 0.0.0.0 10.0.99.2` but doesn't originate it into OSPF (no `default-information originate`), and no other OSPF router has a default",
    "PT0708": "R3: `redistribute rip` under `router ospf 1` has no `subnets`, so subnets such as 10.0.12.0/24 stay out of OSPF",
    "PT0803": "EIGRP AS differs across the cable A.GigabitEthernet0/0 to B.GigabitEthernet0/0: A runs AS 10, B AS 20, so they won't become neighbours once the link is addressed",
    "PT0603": "172.16.0.0/16 is split by other networks (A | B), and A, B run RIP with auto-summary on (no `no auto-summary`), so each advertises the whole of it",
    "PT0604": "172.16.0.0/16 is split by other networks (A | B), and A, B run RIP version 1, which always summarises at the classful boundary, so each advertises the whole of it",
    "PT0325": "ASW.Vlan99 (10.10.99.3/24), its management interface, is shut down, so ASW can't be reached (`ip default-gateway 10.10.99.1` is in its subnet)",
    "PT0327": "P4 is on SW1.FastEthernet0/4, which has no VLAN set (VLAN 1), but its address 192.168.10.14 is in 192.168.10.0/24, VLAN 10's subnet",
    "PT0326": "P4 is on SW1.FastEthernet0/4, which has no VLAN set (VLAN 1), while every other host on SW1 is in a VLAN of its own",
    "PT1006": "NONIC has no network card (no Ethernet port), so it can't be cabled",
    "PT1007": "PC1 is cabled to SW1.FastEthernet0/2, which is a trunk; a host needs an access port in its VLAN",
    "PT1401": "R1 has nothing saved: a reload loses its whole config (`copy running-config startup-config`)",
    "PT1402": "R1's startup-config differs from its running-config (running only: `network 10.0.0.0` under `router rip`): a reload goes back to the saved one (`copy running-config startup-config`)",
    "PT1403": "R1's config register is 0x2142, not 0x2102: 0x2142 ignores the startup-config at boot (`config-register 0x2102`)",
    "PT1405": "R1: `boot system flash:c2900-old.bin` names c2900-old.bin, which isn't in flash",
    "PT0709": "OSPF area differs across the cable R3.FastEthernet0/0 to R5.FastEthernet0/0: R3 has it in area 10, R5 in area 0 (and the two ends aren't in one subnet yet)",
    "PT1009": "PC1's mask 255.255.255.252 (/30) leaves room for only 192.168.1.9 besides itself, and no device in the file has that address, so it can't reach anything",
    "PT1010": "PC2 has IP settings (192.168.10.12/24) but no cable; the rest of 192.168.10.0/24 is cabled to SW",
    "PT0210": "R2 has no serial port (no serial card in its empty slots), but `network 172.30.0.0` under `router rip` matches none of its interfaces and covers R1.Serial0/0/1 (172.30.2.1/30), which has no cable",
    "PT0111": "R1.Serial0/0/0 (10.0.0.1/24) and R2.Serial0/0/0 (10.0.0.1/24) are both /24 on a serial link, where 3 of the file's other 4 addressed serial ports are /30",
    "PT0804": "R2 has `eigrp stub` under `router eigrp 1`, but it sits between EIGRP routers: R3 reaches the rest only through it, and a stub doesn't pass on routes it learns",
    "PT1008": "P5 is in 192.168.11.0/24, but the other hosts on its LAN (P3, P4, PC1) are in 192.168.10.0/24",
}


def test_codes_are_unique_complete_and_documented():
    codes = [c.code for c in CODES]
    assert len(codes) == len(set(codes))
    for c in CODES:
        assert c.code[:4] in FAMILIES and c.severity in ("error", "warning", "note")
        assert c.title and c.explain and c.help, c.code
    assert DOC.read_text(encoding="utf-8") == markdown(), "run: uv run python scripts/audit_codes.py"


@pytest.mark.parametrize("code", [c.code for c in CODES])
def test_every_code_has_a_sentence_that_maps_to_it(code):
    found, _groups = classify(SAMPLES[code])
    assert found.code == code


def test_hardening_findings_are_notes_and_the_rest_are_not():
    for c in CODES:
        assert (c.severity == "note") == (c.code.startswith("PT12") or c.code == "PT0517"), c.code


def native_mismatch():
    net = switching_net()
    edit(net.device("SW1"), " switchport trunk native vlan 99")
    return pktlib.audit(net)


def test_a_problem_carries_its_diagnostic():
    (p,) = native_mismatch()
    assert p.code == "PT0303" and p.severity == "error" and p.heading == "native VLAN mismatch on a trunk"
    assert p.where == "SW0 Fa0/1 ⇄ SW1 Fa0/1"
    assert ("SW0", " switchport trunk native vlan 99") in [(e.device, e.line) for e in p.evidence]
    assert p.help == ["on SW1: interface FastEthernet0/1 / switchport trunk native vlan 99 (or match SW0 to 1)"]
    assert str(p).startswith("Native VLAN mismatch on the trunk")  # still the sentence


def test_every_finding_the_checks_make_here_has_a_code():
    from . import test_audit as t

    nets = [t.routing_net(), t.switching_net(), t.campus_net(), t.mls_net()]
    edit(nets[0].device("R4"), " version 2")
    nets[1].device("SW1").config(["interface fa0/2", " shutdown"])
    for net in nets:
        for p in pktlib.audit(net, hardening=True):
            assert p.code != GENERIC.code, p


PRETTY = """\
error[PT0303]: native VLAN mismatch on a trunk
   --> SW0 Fa0/1 ⇄ SW1 Fa0/1
    |
SW0 | interface FastEthernet0/1
    |  switchport trunk native vlan 99
    |                               ^^ native VLAN
SW1 | interface FastEthernet0/1
    |  (no switchport trunk native vlan)
    |   ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ not set
    = note: Native VLAN mismatch on the trunk SW0.FastEthernet0/1 (native 99) to SW1.FastEthernet0/1
            (native 1)
    = note: untagged frames land in different VLANs at each end
    = help: on SW1: interface FastEthernet0/1 / switchport trunk native vlan 99 (or match SW0 to 1)

error: 1 error, 0 warnings in lab.pkt
"""


def test_pretty_output():
    assert render_pretty(native_mismatch(), "lab.pkt", colour=False, cols=100) == PRETTY


def test_plain_output():
    assert render_plain(native_mismatch(), "lab.pkt") == (
        "  x Native VLAN mismatch on the trunk SW0.FastEthernet0/1 (native 99) to SW1.FastEthernet0/1 (native 1)\n"
        "1 problem(s) in lab.pkt\n"
    )
    assert render_plain([], "lab.pkt") == "lab.pkt: nothing found\n"
    assert render_pretty([], "lab.pkt") == "ok: lab.pkt: nothing found\n"


def test_json_output():
    (line,) = render_json(native_mismatch(), "lab.pkt").splitlines()
    obj = json.loads(line)
    assert set(obj) == {
        "code",
        "severity",
        "title",
        "message",
        "where",
        "devices",
        "evidence",
        "notes",
        "help",
        "file",
        "grouped_under",
    }
    assert obj["code"] == "PT0303" and obj["file"] == "lab.pkt" and obj["devices"] == ["SW0", "SW1"]
    assert all(set(e) == {"device", "line", "span", "label"} for e in obj["evidence"])
    assert all(isinstance(x, str) for x in obj["notes"] + obj["help"])


def test_cli_formats_colour_and_explain(tmp_path):
    net = switching_net()
    edit(net.device("SW1"), " switchport trunk native vlan 99")
    f = tmp_path / "lab.pkt"
    net.save(f)

    def run(*args, env=None):
        return subprocess.run(
            [sys.executable, "-m", "pktlib", *args], capture_output=True, text=True, env=env or os.environ.copy()
        )

    plain = run("audit", str(f))
    assert plain.returncode == 1 and "\x1b[" not in plain.stdout and "error[PT0303]" in plain.stdout
    always = run("audit", "--color", "always", str(f))
    assert "\x1b[1;31merror[PT0303]" in always.stdout
    quiet = run("audit", "--color", "auto", str(f), env=os.environ | {"NO_COLOR": "1"})
    assert "\x1b[" not in quiet.stdout
    js = run("audit", "--format", "json", str(f))
    assert js.returncode == 1 and json.loads(js.stdout.splitlines()[0])["code"] == "PT0303"
    explained = run("explain", "pt0303")
    assert explained.returncode == 0 and explained.stdout.startswith("PT0303: native VLAN mismatch on a trunk")
    assert run("explain", "PT9999").returncode == 1


@pytest.mark.parametrize("encoding", ["cp1252", "ascii"])
def test_cli_on_a_console_that_isnt_utf8(tmp_path, encoding):
    """A Windows console is cp1252: the link arrow and friends fall back to ASCII, and nothing
    stops on a character the console can't show (CI on Windows, 5 Dec 2026)."""
    net = switching_net()
    edit(net.device("SW1"), " switchport trunk native vlan 99")
    f = tmp_path / "lab.pkt"
    net.save(f)
    env = os.environ | {"PYTHONIOENCODING": encoding}
    for args in (["audit", str(f)], ["audit", "--format", "plain", str(f)], ["audit", "--format", "json", str(f)]):
        run = subprocess.run([sys.executable, "-m", "pktlib", *args], capture_output=True, env=env)
        assert run.returncode == 1, run.stderr
        out = run.stdout.decode("ascii")  # pure ASCII whatever the format
        assert "PT0303" in out or "Native VLAN mismatch" in out
    pretty = subprocess.run([sys.executable, "-m", "pktlib", "audit", str(f)], capture_output=True, env=env)
    assert "SW0 Fa0/1 <-> SW1 Fa0/1" in pretty.stdout.decode("ascii")
