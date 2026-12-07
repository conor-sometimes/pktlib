"""Lint a network before you hand it in: what can be checked without running
the simulation.

    pktlib audit lab.pkt            # from a shell; exits 1 if it finds anything
    problems = pktlib.audit(net)    # from Python

Duplicate addresses (MAC, IPv4, IPv6 link-local), config Packet Tracer 8.2 is
known to refuse, PC gateways nobody owns, the two ends of a link in different
subnets, cabled ports left shut down, serial DCE ends with no clock rate,
routers with more than one network and no routing at all, shared OSPF
router-ids, router ports given their subnet's network or broadcast address, a
subnet that overlaps another port's on the same router, or a VTY password under
`security passwords min-length`; and, from `_netlogic`, config two devices disagree on
(trunk against access, native VLAN, allowed VLANs, VTP, a host's VLAN or mask against its
gateway, network statements, RIP version, OSPF area, passive-interface, redistribution,
static next hops).
A clean audit doesn't prove a ping works: still test in Packet Tracer.

`audit(net, hardening=True)` (`pktlib audit --hardening`) also lists security settings a
marker looks for that the network runs fine without: a trunk port still carrying a
`switchport access vlan`, a trunk port (shut down or not) without `switchport nonegotiate`,
a trunk port with no cable, and VTY lines on a device with an RSA key that don't say `transport input ssh`. These are
marking points, not Packet Tracer behaviour: LAN Cybersecurity Assignment 2 (ATU, marked
1 Dec 2026) lost marks on all three in a file whose pings and SSH login worked. RIP version 2
with auto-summary on is listed there too: it only breaks routing with discontiguous networks,
which the audit doesn't judge, but labs ask for `no auto-summary`; it's listed only when the
router has a subnetted network for it to summarise.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Iterable

from ._codes import Code, classify
from ._diag import Evidence, annotate, fill, fold, group
from ._diag import where as _where
from ._errors import PktError
from ._iosconfig import blocks, refused
from ._model import Device, Link, Network
from ._netlogic import SWITCHES, idle_origination
from ._netlogic import check as _network_logic

GIGABIT_ONLY = {"PT-REPEATER-NM-1CGE": "PT-REPEATER-NM-1CFE"}  # card -> the FastEthernet one to use


class Problem(str):
    """One thing the audit found: the sentence it prints, plus `devices`, the names of the
    devices involved (for a grader to point at), and what a compiler-style report needs:
    `code` ("PT0303"), `severity` ("error", "warning" or "note"), `heading`, `where` (a device
    and port, or a link "A Fa0/1 ⇄ B Fa0/1"), `evidence` (the config lines it rests on, with
    carets), `notes` (why it matters) and `help` (what to type, naming the device).
    `pktlib explain CODE` says more about each code."""

    devices: tuple[str, ...]
    evidence: list[Evidence]
    folded: list[Problem]
    _notes: list[str] | None
    _help: list[str] | None

    def __new__(cls, text: str, *devices: str) -> Problem:
        p = super().__new__(cls, text)
        p.devices = tuple(dict.fromkeys(devices))
        p.evidence = []
        p.folded = []
        p._notes = None
        p._help = None
        return p

    @property
    def code_entry(self) -> Code:
        if "_code" not in self.__dict__:
            self.__dict__["_code"], self.__dict__["_groups"] = classify(str(self))
        return self.__dict__["_code"]  # type: ignore[no-any-return]

    @property
    def groups(self) -> dict[str, str]:
        self.code_entry  # noqa: B018  fills the cache
        return self.__dict__["_groups"]  # type: ignore[no-any-return]

    @property
    def code(self) -> str:
        return self.code_entry.code

    @property
    def severity(self) -> str:
        return self.code_entry.severity

    @property
    def heading(self) -> str:
        """The code's short title, as `error[PT0303]: <heading>` prints it."""
        return self.code_entry.title

    @property
    def where(self) -> str:
        return _where(self.code_entry, self.groups, str(self), self.devices)

    @property
    def notes(self) -> list[str]:
        if self._notes is None:
            self._notes = [fill(n, self.groups) for n in self.code_entry.notes]
        return self._notes

    @notes.setter
    def notes(self, value: list[str]) -> None:
        self._notes = list(value)

    @property
    def help(self) -> list[str]:
        """What to type, naming the device; a line whose details the sentence doesn't give
        is left out when another line can stand in."""
        if self._help is not None:
            return self._help
        lines = [fill(h, self.groups) for h in self.code_entry.help]
        known = [ln for ln in lines if not any(f"<{k}>" in ln for k in ("src", "proc", "want"))]
        return known or lines[:1]

    @help.setter
    def help(self, value: list[str]) -> None:
        self._help = list(value)

    def fold_in(self, other: Problem) -> None:
        """Group `other` under this finding: an "also:" note here, and `other` (with whatever
        it had grouped under it) kept in `folded`, so plain and JSON output still list it."""
        self.notes = [*self.notes, f"also: {other}"]
        self.folded = [*self.folded, other, *other.folded]
        other.folded = []

    def as_dict(self) -> dict[str, object]:
        """Every field, for `pktlib audit --format json`."""
        return {
            "code": self.code,
            "severity": self.severity,
            "title": self.heading,
            "message": str(self),
            "where": self.where,
            "devices": list(self.devices),
            "evidence": [
                {"device": e.device, "line": e.line, "span": list(e.span) if e.span else None, "label": e.label}
                for e in self.evidence
            ],
            "notes": self.notes,
            "help": self.help,
        }


def _iface(addr: str | None) -> ipaddress.IPv4Interface | None:
    """The address as an interface, or None when there's none or it's damaged."""
    try:
        return ipaddress.IPv4Interface(addr) if addr else None
    except ValueError:
        return None


def _says(lines: Iterable[str], *want: str) -> bool:
    """A line is exactly the command `want`, IOS shorthand allowed (`sw nonego`)."""
    for line in lines:
        words = line.lower().split()
        if len(words) == len(want) and all(
            len(w) >= 2 and full.startswith(w) for w, full in zip(words, want, strict=True)
        ):
            return True
    return False


def _ends(link: Link) -> list[tuple[str, str]]:
    try:
        return [(d, p) for d, p in link.ends if d != "?"]
    except PktError:
        return []


def _classful_len(ip: ipaddress.IPv4Address) -> int:
    first = int(ip) >> 24
    return 8 if first < 128 else 16 if first < 192 else 24


def hardening(net: Network) -> list[Problem]:
    """Security settings a marker checks that the network works without (see the module doc)."""
    problems: list[Problem] = []
    cabled = {(dev, port) for link in net.links for dev, port in _ends(link)}
    for d in net.devices:
        if not d.has_ios:
            continue
        for header, body in blocks(d.running_config):
            if not header.startswith("interface "):
                continue
            name = header[len("interface ") :]
            mode = next(
                (ln.split()[-1].lower() for ln in body if _says([ln.rsplit(" ", 1)[0]], "switchport", "mode")), ""
            )
            if len(mode) < 2 or not "trunk".startswith(mode):
                continue
            leftover = next(
                (ln.strip() for ln in body if _says([ln.rsplit(" ", 1)[0]], "switchport", "access", "vlan")), None
            )
            if leftover:
                problems.append(
                    Problem(
                        f"{d.name}.{name} is a trunk but still has `{leftover}`: a port is access or trunk, not both",
                        d.name,
                    )
                )
            if not _says(body, "switchport", "nonegotiate"):
                shut = " (it's shut down, but still counts)" if _says(body, "shutdown") else ""
                problems.append(
                    Problem(f"{d.name}.{name} is a trunk without `switchport nonegotiate`, so DTP is on{shut}", d.name)
                )
            # a trunk with no cable: nothing needs it, and it carries every VLAN to whoever plugs
            # in (NRS CA2, ATU, marked Dec 2026: "trunking partially correct, SW7 Gi0/2 configured
            # as trunk" on a port the topology leaves empty). Port-channels have no cable of their own.
            if (d.name, name) not in cabled and not name.lower().startswith(("port-channel", "po")):
                problems.append(
                    Problem(
                        f"{d.name}.{name} is a trunk but has no cable: "
                        "an unused port should be an access port, shut down",
                        d.name,
                    )
                )
        # auto-summary changes nothing when every network on the router is a whole class A, B
        # or C network; with one subnetted it summarises, which breaks discontiguous networks
        # (not judged here), and labs ask for `no auto-summary` with version 2
        subnetted = [
            n
            for n, (addr, _up) in d.interfaces.items()
            if (i := _iface(addr)) is not None and i.network.prefixlen > _classful_len(i.ip)
        ]
        for header, body in blocks(d.running_config):
            v2 = any(ln.split() == ["version", "2"] for ln in body)
            if header == "router rip" and v2 and subnetted and not _says(body, "no", "auto-summary"):
                text = (
                    f"{d.name}: `router rip` runs version 2 with auto-summary on (no `no auto-summary`), "
                    f"and {d.name}.{subnetted[0]} is a subnet that it summarises"
                )
                problems.append(Problem(text, d.name))
        if d.rsa_key is not None:
            for header, body in blocks(d.running_config):
                if header.startswith("line vty") and not _says(body, "transport", "input", "ssh"):
                    problems.append(
                        Problem(
                            f"{d.name}: `{header}` has no `transport input ssh`, so it takes Telnet as well as SSH",
                            d.name,
                        )
                    )
    return problems


def audit(net: Network, *, hardening: bool = False) -> list[Problem]:
    """Everything wrong that can be seen in the file, one Problem each; with
    `hardening=True`, also the security settings in `hardening()`."""
    problems = _audit(net)
    problems += _after_reload(net, problems)
    if hardening:
        problems += _hardening(net)
        problems += [Problem(t, *d) for t, d in idle_origination(net)]
    problems = group(fold(problems), {d.name for d in net.devices if not d.has_ios})
    annotate(net, [*problems, *(f for p in problems for f in p.folded)])
    return problems


def _after_reload(net: Network, now: list[Problem]) -> list[Problem]:
    """Faults that only the saved configs have: what a reload would bring back."""
    from ._netlogic import _meaningful, startup_config

    if not net.edition:  # a release pktlib hasn't checked: its saved config may be stored otherwise
        return []
    swap = {}
    for d in net.devices:
        if not d.has_ios or d.kind not in ("Router", "Switch", "MultiLayerSwitch"):
            continue
        start = startup_config(d)
        if start is not None and _meaningful(start) != _meaningful(d.running_config):
            swap[d.name] = start
    if not swap:
        return []
    try:
        copy = Network.from_bytes(net.to_bytes(), strict=False)
        for name, lines in swap.items():
            copy.device(name).running_config = lines
        later = _audit(copy)
    except PktError:
        return []
    seen = {str(p) for p in now}
    out = []
    for p in later:
        if str(p) in seen or "startup-config" in p or "nothing saved" in p:
            continue
        out.append(Problem(f"After a reload: {p}", *p.devices))
    return out


def _audit(net: Network) -> list[Problem]:
    problems: list[Problem] = []
    owners: dict[str, list[tuple[str, str]]] = defaultdict(list)  # ip -> [(device, port), ...]
    router_ifaces: list[tuple[Device, str, ipaddress.IPv4Interface]] = []
    gateways: set[str] = set()  # addresses a host may use as its gateway, HSRP virtual IPs included
    for d in net.devices:
        lan = d.engine.findtext("LAN_IP_ADDRESS")
        if lan:  # a home router's LAN address, set in its GUI (192.168.0.1 out of the box)
            gateways.add(lan)
        if d.has_ios:  # every interface in the config, sub-interfaces and SVIs included
            earlier: list[tuple[str, ipaddress.IPv4Network]] = []
            for name, (addr, up) in d.interfaces.items():
                if addr:
                    try:
                        iface = ipaddress.IPv4Interface(addr)
                    except ValueError:
                        problems.append(Problem(f"{d.name}.{name}: {addr} isn't an IPv4 address and mask", d.name))
                        continue
                    # a shut port with no cable never uses its address, so it clashes with nothing
                    if up or name not in d.ports or net.link_at(d, name) is not None:
                        owners[str(iface.ip)].append((d.name, name))
                    router_ifaces.append((d, name, iface))
                    # Packet Tracer 8.2 drops either silently when it loads the file and the
                    # port ends up with no address (checks 6 and 25, 27 Oct 2026)
                    nw = iface.network
                    if nw.prefixlen < 31 and iface.ip in (nw.network_address, nw.broadcast_address):
                        which = "network" if iface.ip == nw.network_address else "broadcast"
                        problems.append(
                            Problem(
                                f"{d.name}.{name}: {iface.ip} is the {which} address of {nw}; "
                                "Packet Tracer drops it, so the port has no address",
                                d.name,
                            )
                        )
                    # Packet Tracer replays the config in order and drops an address
                    # whose subnet overlaps an earlier port's (check 6, 27 Oct 2026:
                    # 10.0.0.130/25 on g0/2 after 10.0.0.129/25 on g0/1)
                    clash = next((n for n, other in earlier if other.overlaps(nw)), None)
                    if clash is not None:
                        problems.append(
                            Problem(
                                f"{d.name}.{name}: {iface} overlaps {clash}'s subnet; "
                                "Packet Tracer drops it, so the port has no address",
                                d.name,
                            )
                        )
                    earlier.append((name, nw))
                    gateways.add(str(iface.ip))
                for key, line in d.interface_config(name).items():
                    if key.startswith("standby ") and key.endswith(" ip"):
                        gateways.add(line.split()[-1])
                    elif line.startswith("ip address ") and line.endswith(" secondary"):
                        gateways.add(line.split()[2])  # a second subnet on the same port
        else:
            for p in d:
                if p.address:
                    host = _iface(p.address)
                    if host is None:
                        problems.append(
                            Problem(f"{d.name}.{p.name}: {p.address} isn't an IPv4 address and mask", d.name)
                        )
                        continue
                    owners[str(host.ip)].append((d.name, p.name))

    for mac, who in net.duplicate_macs().items():
        problems.append(
            Problem(
                f"MAC {mac} is used by more than one device: {', '.join(who)}",
                *(w.split()[0].split(".")[0] for w in who),
            )
        )
    for ll, who in net.duplicate_link_locals().items():
        problems.append(
            Problem(
                f"IPv6 link-local {ll} is on more than one device: {', '.join(who)}", *(w.split(".")[0] for w in who)
            )
        )
    # two routers with one OSPF router-id: PT left the link in EXSTART and no
    # OSPF route anywhere (the solar system example, 26 Oct 2026)
    rids: dict[str, list[str]] = defaultdict(list)
    for d in net.devices:
        for header, body in blocks(d.running_config) if d.has_ios else []:
            if header.startswith("router ospf "):
                for line in body:
                    if line.startswith("router-id "):
                        rids[line.split()[1]].append(d.name)
    for rid, names in rids.items():
        if len(names) > 1:
            problems.append(Problem(f"OSPF router-id {rid} is on more than one router: {', '.join(names)}", *names))
    for d in net.devices:
        for line, why in refused(d.running_config, d.model) if d.has_ios else []:
            problems.append(Problem(f"{d.name}: `{line.strip()}` {why}", d.name))

    for ip, where in owners.items():
        if len(where) > 1:
            problems.append(
                Problem(
                    f"{ip} is on more than one port: {', '.join(f'{a}.{b}' for a, b in where)}", *(a for a, _ in where)
                )
            )

    for d in net.devices:
        if d.has_ios or d.dhcp or d.kind == "IpPhone":  # DHCP clients get theirs when the file opens
            continue
        for p in d:
            if p.el.find("IP") is None or p.type in ("eCopperCoaxial", "eModem"):  # no IP over coax or phone line
                continue
            if not p.address:
                if p.link:
                    problems.append(Problem(f"{d.name}.{p.name} is cabled but has no IP", d.name))
                continue
            host = _iface(p.address)
            if host is None:  # reported above
                continue
            if not d.gateway:
                # only a problem when there's a router address in its subnet to point at:
                # a switch-only lab has no gateway to give (found by the CCNA examples)
                if any(i.network == host.network for _, _, i in router_ifaces):
                    problems.append(Problem(f"{d.name} has no default gateway", d.name))
            elif d.gateway not in gateways:
                problems.append(Problem(f"{d.name}'s gateway {d.gateway} isn't any router's address", d.name))
            elif ipaddress.IPv4Address(d.gateway) not in host.network:
                problems.append(Problem(f"{d.name}'s gateway {d.gateway} is outside {host.network}", d.name))

    for link in net.links:
        try:
            pa, pb = link.ports
        except PktError as e:  # a cable naming a port or device the file doesn't have
            problems.append(Problem(f"A cable can't be followed: {e}", *(d for d, _p in _ends(link))))
            continue
        (a, ap), (b, bp) = link.ends
        for p, other in ((pa, pb), (pb, pa)):
            # switch ports only where they face a host: a shut switch-to-switch link can be
            # a lab's way of breaking a loop
            facing_host = p.device.kind in SWITCHES and not other.device.has_ios
            if p.device.has_ios and (p.device.kind == "Router" or facing_host) and not p.up:
                problems.append(Problem(f"{p.device.name}.{p.name} is cabled but shut down", p.device.name))
        ia, ib = _iface(pa.address), _iface(pb.address)
        if ia is not None and ib is not None:
            na, nb = ia.network, ib.network
            if na != nb:
                problems.append(
                    Problem(f"{a}.{ap} ({na}) and {b}.{bp} ({nb}) are cabled together but in different subnets", a, b)
                )
        for p, other in ((pa, pb), (pb, pa)):
            # the AccessPoint-PT-AC's stock card won't step down to 100 Mb/s
            # (seen in Packet Tracer 8.2: red to Fa0/1 and to a PC, green to Gi0/1)
            if p.module in GIGABIT_ONLY and other.type != "eCopperGigabitEthernet":
                problems.append(
                    Problem(
                        f"{p.device.name}.{p.name} ({p.module}) only links to gigabit ports, not "
                        f"{other.device.name}.{other.name}; fit {GIGABIT_ONLY[p.module]} instead",
                        p.device.name,
                        other.device.name,
                    )
                )
        if link.cable == "serial" and link.dce:
            dce = net.device(link.dce.device)[link.dce.port]
            if not dce.setting("clock rate"):
                problems.append(
                    Problem(f"{dce.device.name}.{dce.name} is the DCE end with no clock rate", dce.device.name)
                )

    routers = [d for d in net.devices if d.kind == "Router"]
    for d in routers if len(routers) > 1 else []:  # one router routes between its own networks
        nets = {str(i.network) for dev, _, i in router_ifaces if dev.name == d.name}
        routing = any(line.startswith(("router ", "ip route ")) for line in d.running_config)
        if len(nets) > 1 and not routing:
            problems.append(
                Problem(f"{d.name} has {len(nets)} networks but no routing protocol or static route", d.name)
            )
    so_far = [(str(p), p.devices) for p in problems]
    problems += [Problem(text, *devices) for text, devices in _network_logic(net, so_far)]
    return problems


_hardening = hardening
