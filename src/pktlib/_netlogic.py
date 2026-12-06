"""Network-logic checks for `audit()`: two pieces of config that contradict each other.

Each check compares what two devices say about the same thing (a link, a VLAN, a gateway,
a routing protocol) and reports the disagreement. None of them runs the simulation, and
each message says what the file holds, not what Packet Tracer will do with it.

Switching: trunk on one end of a switch link and access on the other (or access on both
in different VLANs), native VLAN mismatch, a trunk's allowed list leaving out a VLAN used
on both sides of it, a host's access VLAN differing from its gateway's dot1Q tag, a VTP
client's VLAN missing from the server's database, VTP domain or password differing across
a trunk, a router dot1Q tag no switch behind it has, a shut sub-interface or switch port
that hosts rely on.

Hosts: a host whose network (address and mask) differs from its gateway interface's.

Second round (harder troubleshooting files): DTP that can't form a trunk, BPDU guard facing a
switch, port security locking out the host on the cable, a sub-interface on an uncabled port,
`vtp mode` text against the saved mode, serial encapsulation, OSPF timers and authentication,
ACLs that drop a neighbour's routing packets or pass echo but not echo-reply, redistribution
from a missing process or at RIP's hop limit, static routes to nobody or pointing back. ACLs
are read only for those; one that denies on purpose is policy, not a contradiction.

Routing: a link both routers run RIP, OSPF or EIGRP on where only one side's network
statements cover it, RIP version mismatch, passive-interface towards a neighbour, OSPF
area or EIGRP AS mismatch, a router LAN with hosts that no routing protocol advertises,
redistribution in one direction only, routes redistributed into RIP or EIGRP with no
metric, and a static route whose next hop is in none of the router's subnets.
"""

from __future__ import annotations

import contextlib
import ipaddress
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from ._errors import PktError
from ._iosconfig import blocks
from ._model import Device, Network, Port
from ._ports import canonical_port

Found = tuple[str, tuple[str, ...]]  # (sentence, device names)
SWITCHES = {"Switch", "MultiLayerSwitch"}
IGPS = ("rip", "ospf", "eigrp")
NAMES = {"rip": "RIP", "ospf": "OSPF", "eigrp": "EIGRP", "bgp": "BGP"}
ALL_VLANS = frozenset(range(1, 4095))


def _canon(name: str) -> str:
    try:
        return canonical_port(name)
    except PktError:  # not a port name pktlib knows: compare as written
        return name


def _starts(line: str, *want: str) -> list[str] | None:
    """The words after `want` if the line starts with it (IOS shorthand allowed), else None."""
    words = line.split()
    if len(words) < len(want):
        return None
    for w, full in zip(words, want, strict=False):
        if not (full.startswith(w.lower()) and (len(w) >= 2 or w.lower() == full)):
            return None
    return words[len(want) :]


def _ip(text: str) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(text)
    except ValueError:
        return None


def _classful(ip: ipaddress.IPv4Address) -> ipaddress.IPv4Network:
    first = int(ip) >> 24
    plen = 8 if first < 128 else 16 if first < 192 else 24
    return ipaddress.IPv4Network(f"{ip}/{plen}", strict=False)


def _wild_match(ip: ipaddress.IPv4Address, addr: str, wild: str) -> bool:
    a, w = _ip(addr), _ip(wild)
    if a is None or w is None:
        return False
    keep = ~int(w) & 0xFFFFFFFF
    return int(ip) & keep == int(a) & keep


def _vlan_list(text: str) -> set[int]:
    out: set[int] = set()
    for part in text.split(","):
        lo, _, hi = part.partition("-")
        if lo.strip().isdigit() and (not hi or hi.strip().isdigit()):
            out.update(range(int(lo), int(hi or lo) + 1))
    return out


def _vlans_text(vlans: Iterable[int]) -> str:
    return ", ".join(str(v) for v in sorted(vlans))


@dataclass
class Proc:
    """One `router rip|ospf|eigrp|bgp` block."""

    kind: str
    ident: str
    header: str
    body: list[str]

    @property
    def label(self) -> str:
        return f"`{self.header}`"


@dataclass
class Ios:
    """What one IOS device's running config says, read once."""

    dev: Device
    bodies: dict[str, list[str]] = field(default_factory=dict)  # interface name -> its lines
    addrs: dict[str, tuple[ipaddress.IPv4Interface, bool]] = field(default_factory=dict)  # name -> (addr, up)
    procs: list[Proc] = field(default_factory=list)
    statics: list[tuple[ipaddress.IPv4Network, str]] = field(default_factory=list)  # (prefix, line)

    @classmethod
    def read(cls, d: Device) -> Ios:
        me = cls(d)
        for header, body in blocks(d.running_config):
            if header.startswith("interface "):
                me.bodies[header[len("interface ") :]] = body
            words = header.split()
            if len(words) >= 2 and words[0] == "router" and words[1] in NAMES:
                me.procs.append(Proc(words[1], words[2] if len(words) > 2 else "", header, body))
            if len(words) >= 5 and words[:2] == ["ip", "route"] and words[2] != "vrf":
                with contextlib.suppress(ValueError):
                    me.statics.append((ipaddress.IPv4Network(f"{words[2]}/{words[3]}", strict=False), header))
        for name, (addr, up) in d.interfaces.items():
            if addr:
                try:
                    me.addrs[name] = (ipaddress.IPv4Interface(addr), up)
                except ValueError:
                    continue
        return me

    def runs(self, kind: str) -> list[Proc]:
        return [p for p in self.procs if p.kind == kind]

    def body(self, port: str) -> list[str]:
        return self.bodies.get(port, [])

    # switch ports
    def routed(self, port: str) -> bool:
        return any(_starts(ln, "no", "switchport") == [] for ln in self.body(port))

    def mode(self, port: str) -> str | None:
        """'trunk', 'access', 'dynamic auto', 'dynamic desirable' or None (not set)."""
        mode = None
        for ln in self.body(port):
            rest = [w.lower() for w in _starts(ln, "switchport", "mode") or []]
            if len(rest) == 1:
                mode = next((m for m in ("trunk", "access") if m.startswith(rest[0])), None)
            elif len(rest) == 2 and "dynamic".startswith(rest[0]):
                mode = next((f"dynamic {m}" for m in ("auto", "desirable") if m.startswith(rest[1])), None)
        return mode

    def says(self, port: str, *want: str) -> bool:
        """The interface has the line `want` exactly (IOS shorthand allowed)."""
        return any(_starts(ln, *want) == [] for ln in self.body(port))

    def _number(self, port: str, *want: str) -> int | None:
        found = None
        for ln in self.body(port):
            rest = _starts(ln, *want)
            if rest and len(rest) == 1 and rest[0].isdigit():
                found = int(rest[0])
            elif _starts(ln, "no", *want) is not None:
                found = None
        return found

    def access_vlan(self, port: str) -> int:
        return self._number(port, "switchport", "access", "vlan") or 1

    def native(self, port: str) -> int:
        return self._number(port, "switchport", "trunk", "native", "vlan") or 1

    def allowed(self, port: str) -> tuple[frozenset[int], str] | None:
        """The trunk's allowed VLANs and the last line setting them, or None (all)."""
        now: set[int] | None = None
        last = ""
        for ln in self.body(port):
            rest = _starts(ln, "switchport", "trunk", "allowed", "vlan")
            if not rest:
                continue
            last = ln
            word = rest[0].lower()
            if word == "all":
                now = None
            elif word == "none":
                now = set()
            elif word in ("add", "remove", "except") and len(rest) > 1:
                listed = _vlan_list(rest[1])
                base = set(ALL_VLANS) if now is None else now
                now = base | listed if word == "add" else base - listed if word == "remove" else set(ALL_VLANS) - listed
            else:
                now = _vlan_list(rest[0])
        return None if now is None else (frozenset(now), last)

    # router sub-interfaces
    def dot1q(self, name: str) -> tuple[int, bool] | None:
        """The sub-interface's (VLAN tag, native) from `encapsulation dot1Q N [native]`."""
        for ln in self.body(name):
            rest = _starts(ln, "encapsulation", "dot1q")
            if rest and rest[0].isdigit():
                return int(rest[0]), any(w.lower() == "native" for w in rest[1:])
        return None

    def tags(self, port: str) -> dict[int, str]:
        """VLAN tag -> sub-interface name, for the dot1Q sub-interfaces of a physical port."""
        out = {}
        for name in self.bodies:
            if name.startswith(port + "."):
                tag = self.dot1q(name)
                if tag:
                    out[tag[0]] = name
        return out

    # routing
    def covers(self, proc: Proc, name: str, iface: ipaddress.IPv4Interface) -> str | None:
        """Whether `proc` runs on interface `name`: '' for yes, the area for OSPF, None for no."""
        ip = iface.ip
        if proc.kind == "ospf":
            for ln in self.body(name):
                rest = _starts(ln, "ip", "ospf")
                if rest and len(rest) >= 3 and rest[0] == proc.ident and rest[1].lower() == "area":
                    return _area(rest[2])
        for ln in proc.body:
            rest = _starts(ln, "network")
            if not rest:
                continue
            if proc.kind == "ospf":
                if len(rest) >= 4 and rest[2].lower() == "area" and _wild_match(ip, rest[0], rest[1]):
                    return _area(rest[3])
            elif proc.kind == "rip" or (proc.kind == "eigrp" and len(rest) == 1):
                net = _ip(rest[0])
                if net is not None and _classful(net) == _classful(ip):
                    return ""
            elif proc.kind == "eigrp":
                wild = rest[1]
                w = _ip(wild)
                if w is not None and int(w) >> 31:  # a mask: IOS takes it and turns it round
                    wild = str(ipaddress.IPv4Address(~int(w) & 0xFFFFFFFF))
                if _wild_match(ip, rest[0], wild):
                    return ""
        return None

    def passive(self, proc: Proc, name: str) -> bool:
        default = any(_starts(ln, "passive-interface", "default") == [] for ln in proc.body)
        for ln in proc.body:
            rest = _starts(ln, "no", "passive-interface")
            if rest and _canon(" ".join(rest)) == name:
                return False
        if default:
            return True
        return any((rest := _starts(ln, "passive-interface")) and _canon(" ".join(rest)) == name for ln in proc.body)

    def rip_version(self, proc: Proc) -> int:
        version = 1
        for ln in proc.body:
            rest = _starts(ln, "version")
            if rest and rest[0] in ("1", "2"):
                version = int(rest[0])
        return version

    def redistributes(self, proc: Proc, kind: str) -> list[str]:
        return [ln for ln in proc.body if (rest := _starts(ln, "redistribute")) and rest[0].lower() == kind]

    def connected(self) -> list[tuple[ipaddress.IPv4Network, str]]:
        return [(i.network, n) for n, (i, _up) in self.addrs.items()]


def _area(text: str) -> str:
    ip = _ip(text)
    if ip is not None:
        return str(int(ip))
    return text


def check(net: Network, earlier: Iterable[Found] = ()) -> list[Found]:
    """Every contradiction this module knows, in a stable order. `earlier` are the plain
    audit's findings, so the model doesn't report a failure they already explain."""
    ios = {d.name: Ios.read(d) for d in net.devices if d.has_ios}
    links: dict[tuple[str, str], Port] = {}  # (device, port) -> the port at the far end
    for link in net.links:
        try:
            a, b = link.ports
        except PktError:  # a cable to a device the file doesn't have
            continue
        links[(a.device.name, a.name)] = b
        links[(b.device.name, b.name)] = a
    found: list[Found] = []
    found += _physical(net, ios)  # first: everything behind a powered-off device follows from it
    found += _switching(net, ios, links)
    found += _hosts(net, ios, links)
    found += _ports_more(net, ios, links)
    found += _cables(net)
    found += _statements(ios)
    found += _protocol_facts(net, ios)
    found += _defaults(net, ios)
    found += _subnets_keyword(ios)
    if net.edition:  # how older releases store the startup-config hasn't been checked
        found += _saved(ios)
    found += _odds(net, ios, links)
    found += _channels(net, ios)
    found += _third(net, ios, links)
    found += _routing(net, ios)
    found += _serial(net, ios)
    found += _serial_masks(net, ios)
    found += _icmp_both_ways(net, ios)
    found = list(dict.fromkeys(found))
    # an area told for an end with no address yet, when the same subnet's mismatch is told already
    mismatch = [t for t, _d in found if t.startswith("OSPF area mismatch on ")]
    found = [
        (t, d)
        for t, d in found
        if not (
            t.endswith("has no address in it yet)")
            and any(f"({t.split(' has ')[1].split(' in area')[0]})" in o and all(x in o for x in d) for o in mismatch)
        )
    ]
    from ._netsim import check as _model_check  # it builds on this module

    found += _model_check(net, ios, [*earlier, *found])
    return list(dict.fromkeys(found))


# ---------------------------------------------------------------- switching


def _is_switch(ios: dict[str, Ios], d: Device) -> bool:
    return d.kind in SWITCHES and d.name in ios


def _switch_links(net: Network, ios: dict[str, Ios]) -> list[tuple[Port, Port]]:
    """Cables between two switch ports (not routed ports of a multilayer switch)."""
    out = []
    for link in net.links:
        try:
            a, b = link.ports
        except PktError:
            continue
        if all(_is_switch(ios, p.device) and not ios[p.device.name].routed(p.name) for p in (a, b)):
            out.append((a, b))
    return out


def _stick_links(net: Network, ios: dict[str, Ios]) -> list[tuple[Port, Port]]:
    """(router port with dot1Q sub-interfaces, switch port) for every such cable."""
    out = []
    for link in net.links:
        try:
            a, b = link.ports
        except PktError:
            continue
        for r, s in ((a, b), (b, a)):
            if (
                r.device.name in ios
                and not _is_switch(ios, r.device)
                and ios[r.device.name].tags(r.name)
                and _is_switch(ios, s.device)
                and not ios[s.device.name].routed(s.name)
            ):
                out.append((r, s))
    return out


def _used_vlans(ios: dict[str, Ios], d: Device, links: dict[tuple[str, str], Port]) -> dict[int, list[str]]:
    """VLAN -> 'Switch.port' for this switch's cabled, up access ports facing a non-switch."""
    me = ios[d.name]
    out: dict[int, list[str]] = defaultdict(list)
    for p in d:
        peer = links.get((d.name, p.name))
        if peer is None or me.routed(p.name) or me.mode(p.name) == "trunk" or not p.up:
            continue
        if _is_switch(ios, peer.device):
            continue
        out[me.access_vlan(p.name)].append(f"{d.name}.{p.name}")
        voice = me._number(p.name, "switchport", "voice", "vlan")
        if voice:
            out[voice].append(f"{d.name}.{p.name}")
    return out


def _vlan_db(net: Network, ios: dict[str, Ios], d: Device) -> set[int]:
    """The VLANs a switch has: a VTP client's come from its server (same domain)."""
    vtp = d.vtp
    if vtp is not None and vtp.mode == "client" and vtp.domain:
        for me in ios.values():
            other = me.dev.vtp
            if me.dev.kind in SWITCHES and other is not None and other.mode == "server" and other.domain == vtp.domain:
                return set(me.dev.vlans) | set(d.vlans)
    return set(d.vlans)


def _switching(net: Network, ios: dict[str, Ios], links: dict[tuple[str, str], Port]) -> list[Found]:
    found: list[Found] = []
    sw_links = _switch_links(net, ios)
    stick = _stick_links(net, ios)

    # 1. each switch-to-switch cable: mode, native VLAN
    for a, b in sw_links:
        ia, ib = ios[a.device.name], ios[b.device.name]
        ma, mb = ia.mode(a.name), ib.mode(b.name)
        ea, eb = f"{a.device.name}.{a.name}", f"{b.device.name}.{b.name}"
        devs = (a.device.name, b.device.name)
        if {ma, mb} == {"trunk", "access"}:
            t, acc = (ea, eb) if ma == "trunk" else (eb, ea)
            found.append((f"{t} is a trunk but {acc}, at the other end of its cable, is an access port", devs))
        elif ma == mb == "access" and ia.access_vlan(a.name) != ib.access_vlan(b.name):
            va, vb = ia.access_vlan(a.name), ib.access_vlan(b.name)
            found.append((f"{ea} (access, VLAN {va}) and {eb} (access, VLAN {vb}) are cabled together", devs))
        elif ma == mb == "trunk" and ia.native(a.name) != ib.native(b.name):
            na, nb = ia.native(a.name), ib.native(b.name)
            found.append((f"Native VLAN mismatch on the trunk {ea} (native {na}) to {eb} (native {nb})", devs))

    # 2. router-on-a-stick cables: the switch end has to carry the tags
    for r, s in stick:
        ir, isw = ios[r.device.name], ios[s.device.name]
        tags = ir.tags(r.name)
        er, es = f"{r.device.name}.{r.name}", f"{s.device.name}.{s.name}"
        devs = (r.device.name, s.device.name)
        if isw.mode(s.name) == "access":
            found.append((f"{er} has dot1Q sub-interfaces (VLAN {_vlans_text(tags)}) but {es} is an access port", devs))
            continue
        natives = [t for t, sub in tags.items() if (ir.dot1q(sub) or (0, False))[1]]
        if natives and isw.mode(s.name) == "trunk" and natives[0] != isw.native(s.name):
            found.append(
                (
                    f"Native VLAN mismatch on {er} (`encapsulation dot1Q {natives[0]} native`) "
                    f"to {es} (native {isw.native(s.name)})",
                    devs,
                )
            )

    # 3. allowed lists on trunks that are the only way between two parts of the network
    nodes: dict[str, set[tuple[str, Port, Port]]] = defaultdict(set)  # device -> {(other, mine, theirs)}
    for a, b in sw_links + stick:
        nodes[a.device.name].add((b.device.name, a, b))
        nodes[b.device.name].add((a.device.name, b, a))
    used: dict[str, dict[int, list[str]]] = {}
    for name in nodes:
        d = net.device(name)
        if _is_switch(ios, d):
            used[name] = _used_vlans(ios, d, links)
        else:  # a router on a stick: its tags, on the ports cabled to switches
            used[name] = defaultdict(list)
            for _other, mine, _theirs in nodes[name]:
                for tag, sub in ios[name].tags(mine.name).items():
                    used[name][tag].append(f"{name}.{sub}")

    def side(start: str, cut: tuple[Port, Port]) -> set[str]:
        seen, todo = {start}, [start]
        while todo:
            here = todo.pop()
            if here not in ios or (here != start and not _is_switch(ios, net.device(here))):
                continue  # traffic doesn't cross a router
            pair = {cut[0].device.name, cut[1].device.name}
            for other, _mine, _theirs in nodes[here]:
                # every cable between the same two switches counts as one: an EtherChannel,
                # or parallel links STP blocks, are no second path
                if {here, other} == pair or other in seen:
                    continue
                seen.add(other)
                todo.append(other)
        return seen

    pruned: dict[tuple[str, str, str, int], tuple[list[str], list[str], list[str]]] = {}
    lacking: dict[tuple[str, int], list[str]] = {}
    for a, b in sw_links + stick:
        left, right = side(a.device.name, (a, b)), side(b.device.name, (a, b))
        if left & right:
            continue  # another path joins the two sides: pruning one link is a design choice
        on_left: dict[int, list[str]] = defaultdict(list)
        on_right: dict[int, list[str]] = defaultdict(list)
        for names, into in ((left, on_left), (right, on_right)):
            for n in names:
                for v, where in used.get(n, {}).items():
                    into[v] += where
        needed = set(on_left) & set(on_right)
        for p, q in ((a, b), (b, a)):
            if not _is_switch(ios, p.device):
                continue
            have = _vlan_db(net, ios, p.device)
            for v in sorted(needed - have - {1}):
                lkey = (p.device.name, v)
                if lkey not in lacking:
                    lacking[lkey] = sorted(set(on_left[v] + on_right[v]))
            allowed = ios[p.device.name].allowed(p.name)
            if allowed is None:
                continue
            missing = sorted(needed - allowed[0])
            for v in missing:
                key = (p.device.name, q.device.name, allowed[1], v)
                pruned.setdefault(key, ([], [], sorted(set(on_left[v] + on_right[v]))))
                pruned[key][0].append(p.name)
                pruned[key][1].append(q.name)
    for (name, v), where in lacking.items():
        found.append(
            (
                f"{name} has no VLAN {v} in its VLAN database, but VLAN {v} is used on both sides of it "
                f"({', '.join(where)})",
                (name,),
            )
        )
    for (pd, qd, line, v), (ports_p, ports_q, where) in pruned.items():
        if len(ports_p) == 1:
            text = f"{pd}.{ports_p[0]} (`{line}`) leaves out VLAN {v}, which is used on both sides of its cable"
            text += f" to {qd}.{ports_q[0]}: {', '.join(where)}"
        else:
            text = f"{pd}.{', '.join(ports_p)} (`{line}`) leave out VLAN {v}, which is used on both sides of their"
            text += f" cables to {qd}.{', '.join(ports_q)}: {', '.join(where)}"
        found.append((text, (pd, qd)))

    # 4. VTP: domain and password across trunks, between servers and clients
    for a, b in sw_links:
        ia, ib = ios[a.device.name], ios[b.device.name]
        modes = {ia.mode(a.name), ib.mode(b.name)}
        if "access" in modes or "trunk" not in modes:
            continue
        vtp_a, vtp_b = a.device.vtp, b.device.vtp
        if vtp_a is None or vtp_b is None or {vtp_a.mode, vtp_b.mode} - {"server", "client"}:
            continue
        if not vtp_a.domain or not vtp_b.domain:
            continue  # a switch with no domain takes the first one it hears
        devs = (a.device.name, b.device.name)
        cable = f"{a.device.name}.{a.name} to {b.device.name}.{b.name}"
        if vtp_a.domain != vtp_b.domain:
            found.append(
                (
                    f"VTP domain mismatch across the trunk {cable}: {a.device.name} is in {vtp_a.domain!r}, "
                    f"{b.device.name} in {vtp_b.domain!r}",
                    devs,
                )
            )
        elif vtp_a.password != vtp_b.password:
            found.append(
                (
                    f"VTP password mismatch across the trunk {cable}: {a.device.name} has {vtp_a.password!r}, "
                    f"{b.device.name} {vtp_b.password!r}",
                    devs,
                )
            )

    # 5. VLANs that the VLAN database they come from doesn't have
    groups: dict[str, set[str]] = {}  # switch -> its switched network (any switch cable)
    for d in net.devices:
        if _is_switch(ios, d) and d.name not in groups:
            seen, todo = {d.name}, [d.name]
            while todo:
                here = todo.pop()
                for other, _m, _t in nodes.get(here, ()):
                    if other not in seen and _is_switch(ios, net.device(other)):
                        seen.add(other)
                        todo.append(other)
            for n in seen:
                groups[n] = seen

    def server_of(d: Device) -> Device | None:
        """The VTP server a client takes its VLANs from: same domain, same switched network."""
        vtp = d.vtp
        if vtp is None or vtp.mode != "client" or not vtp.domain:
            return None
        for n in sorted(groups[d.name]):
            other = net.device(n).vtp
            if other is not None and other.mode == "server" and other.domain == vtp.domain:
                return net.device(n)
        return None

    for d in net.devices:
        if not _is_switch(ios, d) or d.vtp is None:
            continue
        server = server_of(d)
        if server is not None:
            db = server.vlans
            whose = f"the VLAN database of {server.name}, the VTP server for domain {d.vtp.domain!r}"
            owners: tuple[str, ...] = (d.name, server.name)
        elif d.vtp.mode == "transparent":
            db, whose, owners = d.vlans, f"{d.name}'s own VLAN database (it's VTP transparent)", (d.name,)
        else:
            continue
        for v, where in sorted(_used_vlans(ios, d, links).items()):
            if v not in db:
                found.append((f"{', '.join(where)} is in VLAN {v}, which isn't in {whose}", owners))

    # 6. a router's dot1Q tag that no switch it's cabled to has in its VLAN database
    for r, s in stick:
        known: set[int] = set()
        for n in groups.get(s.device.name, {s.device.name}):
            sw = net.device(n)
            known |= set((server_of(sw) or sw).vlans)  # a client's VLANs are its server's
        for tag, sub in sorted(ios[r.device.name].tags(r.name).items()):
            if tag not in known:
                found.append(
                    (
                        f"{r.device.name}.{sub} tags VLAN {tag}, which isn't in the VLAN database of "
                        f"any switch behind {s.device.name}.{s.name}",
                        (r.device.name, s.device.name),
                    )
                )
    return found


# ---------------------------------------------------------------- hosts


def _hosts(net: Network, ios: dict[str, Ios], links: dict[tuple[str, str], Port]) -> list[Found]:
    """A host's network against its gateway's, the gateway's VLAN against the host's access port,
    and a shut gateway interface."""
    # gateway address -> (device, interface, the subnet it's in there)
    owners: dict[ipaddress.IPv4Address, tuple[str, str, ipaddress.IPv4Interface]] = {}
    for name, me in ios.items():
        for ifname, (iface, up) in me.addrs.items():
            if not up and ifname in me.dev.ports and (name, ifname) not in links:
                continue  # shut with no cable: it isn't anyone's gateway
            owners.setdefault(iface.ip, (name, ifname, iface))
            for ln in me.body(ifname):
                words = ln.split()
                if len(words) >= 3 and words[0] == "standby" and words[-2] == "ip" and (ip := _ip(words[-1])):
                    owners.setdefault(ip, (name, ifname, iface))  # HSRP: the port's own subnet
                elif len(words) == 5 and words[:2] == ["ip", "address"] and words[4] == "secondary":
                    try:
                        second = ipaddress.IPv4Interface(f"{words[2]}/{words[3]}")
                    except ValueError:
                        continue
                    owners.setdefault(second.ip, (name, ifname, second))
    found: list[Found] = []
    for d in net.devices:
        if d.has_ios or d.dhcp or d.kind == "IpPhone" or not d.gateway:
            continue
        gw = _ip(d.gateway)
        if gw is None or gw not in owners:
            continue
        rname, ifname, giface = owners[gw]
        me = ios[rname]
        gup = me.addrs[ifname][1]
        gws = f"{rname}.{ifname}"
        for p in d:
            if not p.address:
                continue
            try:
                host = ipaddress.IPv4Interface(p.address)
            except ValueError:
                continue
            if gw not in host.network:
                continue  # the main audit reports a gateway outside the subnet
            if host.network != giface.network:
                found.append(
                    (
                        f"{d.name}.{p.name} is {host.with_prefixlen} ({host.network}) but its gateway "
                        f"{gws} is {giface.with_prefixlen} ({giface.network})",
                        (d.name, rname),
                    )
                )
            sw = links.get((d.name, p.name))
            if sw is not None and _is_switch(ios, sw.device) and not ios[sw.device.name].routed(sw.name):
                si = ios[sw.device.name]
                tag = me.dot1q(ifname)
                svi = int(ifname[4:]) if ifname.startswith("Vlan") and ifname[4:].isdigit() else None
                gvlan, where = (tag[0] if tag else svi), gws
                gsw = links.get((rname, ifname))  # a router port cabled straight to an access port
                if gvlan is None and gsw is not None and gsw.device.name in ios and _is_switch(ios, gsw.device):
                    gi = ios[gsw.device.name]
                    if not gi.routed(gsw.name) and gi.mode(gsw.name) != "trunk":
                        gvlan = gi.access_vlan(gsw.name)
                        where = f"{gws}, on {gsw.device.name}.{gsw.name}"
                if gvlan is not None and si.mode(sw.name) != "trunk" and si.access_vlan(sw.name) != gvlan:
                    found.append(
                        (
                            f"{d.name} is on {sw.device.name}.{sw.name} in VLAN {si.access_vlan(sw.name)}, "
                            f"but its gateway {gw} ({where}) is in VLAN {gvlan}",
                            (d.name, sw.device.name, rname),
                        )
                    )
        physical = ifname in me.dev.ports and links.get((rname, ifname)) is not None
        if not gup and not physical:  # a cabled port that's shut is reported by the main audit
            found.append((f"{gws} is shut down, and {d.name} uses it ({gw}) as its gateway", (rname, d.name)))
    return found


# ---------------------------------------------------------------- routing


def _routing(net: Network, ios: dict[str, Ios]) -> list[Found]:
    found: list[Found] = []
    routers = {n: me for n, me in ios.items() if me.procs}

    # each subnet two routers share, for each protocol both run
    by_net: dict[ipaddress.IPv4Network, list[tuple[str, str, ipaddress.IPv4Interface]]] = defaultdict(list)
    for n, me in routers.items():
        for ifname, (iface, up) in me.addrs.items():
            if up and iface.network.prefixlen < 32:
                by_net[iface.network].append((n, ifname, iface))
    told: set[tuple[str, str, str]] = set()
    for subnet, ends in sorted(by_net.items(), key=lambda kv: (int(kv[0].network_address), kv[0].prefixlen)):
        for i, (an, aif, aip) in enumerate(ends):
            for bn, bif, bip in ends[i + 1 :]:
                if an == bn:
                    continue
                found += _pair(routers, subnet, (an, aif, aip), (bn, bif, bip), told)

    # router LANs with hosts that nothing advertises
    hosts: list[tuple[ipaddress.IPv4Address, str]] = []
    for d in net.devices:
        if d.has_ios:
            continue
        for p in d:
            if p.address:
                try:
                    hosts.append((ipaddress.IPv4Interface(p.address).ip, d.name))
                except ValueError:
                    continue
    talkers = [n for n, me in routers.items() if any(me.runs(k) for k in IGPS)]
    for n in talkers if len(talkers) > 1 else []:
        me = routers[n]
        igps = [p for p in me.procs if p.kind in IGPS]
        if any(_starts(ln, "redistribute", "connected") is not None for p in me.procs for ln in p.body):
            continue
        if any(_starts(ln, "default-information", "originate") is not None for p in me.procs for ln in p.body):
            continue
        for ifname, (iface, up) in sorted(me.addrs.items()):
            on_it = sorted({h for ip, h in hosts if ip in iface.network})
            if not up or not on_it:
                continue
            if any(me.covers(p, ifname, iface) is not None for p in igps):
                continue
            if any(_bgp_covers(p, iface.network) for p in me.runs("bgp")):
                continue
            mine = {i.ip for i, _u in me.addrs.values()}
            if any(
                prefix.supernet_of(iface.network)
                and len(ln.split()) > 4
                and _ip(ln.split()[4]) in mine  # a static route pointing at this router
                for other, them in ios.items()
                if other != n
                for prefix, ln in them.statics
            ):
                continue
            kinds = " and ".join(sorted({NAMES[p.kind] for p in igps}))
            found.append(
                (
                    f"{n}.{ifname} ({iface.network}, with {', '.join(on_it)}) isn't in any of {n}'s "
                    f"{kinds} network statements, so {n} doesn't advertise it",
                    (n,),
                )
            )

    # redistribution between the IGPs one router runs
    for n, me in routers.items():
        running = {k: me.runs(k) for k in IGPS if any(_in_use(me, p) for p in me.runs(k))}
        for x, y in ((x, y) for i, x in enumerate(IGPS) for y in IGPS[i + 1 :]):
            if x not in running or y not in running:
                continue
            x_into_y = any(me.redistributes(p, x) for p in running[y])
            y_into_x = any(me.redistributes(p, y) for p in running[x])
            if x_into_y != y_into_x:
                done, missing = (x, y) if x_into_y else (y, x)
                found.append(
                    (
                        f"{n} redistributes {NAMES[done]} into {NAMES[missing]} but not {NAMES[missing]} "
                        f"into {NAMES[done]} (no `redistribute {missing}` under "
                        f"{', '.join(proc.label for proc in running[done])})",
                        (n,),
                    )
                )
        for kind in ("rip", "eigrp"):
            for proc in me.runs(kind):
                if any(_starts(ln, "default-metric") for ln in proc.body):
                    continue
                for ln in proc.body:
                    rest = _starts(ln, "redistribute")
                    if not rest or rest[0].lower() in ("connected", "static") or rest[0].lower() == kind:
                        continue
                    if any(w.lower() == "metric" for w in rest):
                        continue
                    found.append(
                        (f"{n}: `{ln.strip()}` under {proc.label} has no metric, and no default-metric is set", (n,))
                    )

    # redistribute from a process the router doesn't have; RIP seed metrics at the hop limit
    for n, me in routers.items():
        for proc in me.procs:
            for ln in proc.body:
                rest = _starts(ln, "redistribute")
                if not rest or len(rest) < 2 or rest[0].lower() not in ("ospf", "eigrp", "bgp"):
                    continue
                if rest[1].isdigit() and not any(p.kind == rest[0].lower() and p.ident == rest[1] for p in me.procs):
                    have = ", ".join(p.label for p in me.runs(rest[0].lower())) or "none"
                    found.append(
                        (
                            f"{n}: `{ln.strip()}` under {proc.label}, but {n} has no `router {rest[0]} {rest[1]}` "
                            f"(it has: {have})",
                            (n,),
                        )
                    )
        for proc in me.runs("rip"):
            for ln in proc.body:
                words = ln.split()
                metric = None
                if words[:1] == ["default-metric"] and len(words) == 2 and words[1].isdigit():
                    metric = int(words[1])
                elif words[:1] == ["redistribute"] and "metric" in words[:-1]:
                    m = words[words.index("metric") + 1]
                    metric = int(m) if m.isdigit() else None
                if metric is not None and metric >= 15:
                    found.append(
                        (
                            f"{n}: `{ln.strip()}` under `router rip` starts those routes at {metric} hops, "
                            "and RIP counts 16 as unreachable",
                            (n,),
                        )
                    )

    # static routes: next hop off every subnet, on a subnet where nobody has it, or back
    # towards a router that can only reach the network through this one
    everyone: set[ipaddress.IPv4Address] = set()
    for d in net.devices:
        lan = _ip(d.engine.findtext("LAN_IP_ADDRESS") or "")
        if lan:
            everyone.add(lan)
        for p in d if not d.has_ios else []:
            if p.address:
                with contextlib.suppress(ValueError):
                    everyone.add(ipaddress.IPv4Interface(p.address).ip)
    for me in ios.values():
        for ifname, (iface, _up) in me.addrs.items():
            everyone.add(iface.ip)
            for ln in me.body(ifname):
                words = ln.split()
                if (words[:1] in (["standby"], ["vrrp"], ["glbp"]) or words[-1:] == ["secondary"]) and words:
                    for w in words:
                        if (ip := _ip(w)) is not None:
                            everyone.add(ip)
    dhcp = any(not d.has_ios and d.dhcp for d in net.devices)
    neighbours: dict[str, set[str]] = defaultdict(set)  # every IOS device, routing protocol or not
    on_net: dict[ipaddress.IPv4Network, set[str]] = defaultdict(set)
    for m, them in ios.items():
        for iface, up in them.addrs.values():
            if up:
                on_net[iface.network].add(m)
    for names in on_net.values():
        for m in names:
            neighbours[m] |= names - {m}
    owner_of = {iface.ip: n for n, me in ios.items() for iface, _up in me.addrs.values()}
    for n, me in ios.items():
        nets = me.connected()
        for prefix, line in me.statics:
            words = line.split()
            hop = _ip(words[4])
            if hop is None:
                continue  # an exit interface (maybe with a next hop on it)
            if not any(hop in subnet for subnet, _i in nets):
                found.append((f"{n}: `{line}`: next hop {hop} isn't in any of {n}'s subnets", (n,)))
                continue
            if hop not in everyone and not dhcp:
                found.append((f"{n}: `{line}`: no device in the file has the next hop {hop}", (n,)))
                continue
            via = owner_of.get(hop)
            if via is None or via == n or prefix.prefixlen == 0:
                continue
            owners = {
                m for m, them in ios.items() for iface, _u in them.addrs.values() if iface.network.overlaps(prefix)
            }
            if not owners or n in owners or via in owners:
                continue
            seen, todo = {via, n}, [via]
            while todo:
                here = todo.pop()
                for other in neighbours[here] - seen:
                    seen.add(other)
                    todo.append(other)
            if not seen & owners - {n}:
                found.append(
                    (
                        f"{n}: `{line}` sends {prefix} to {via}, which can only reach it back through {n} "
                        f"(it's on {', '.join(sorted(owners))})",
                        (n, via),
                    )
                )
    return found


def _in_use(me: Ios, proc: Proc) -> bool:
    return any(me.covers(proc, name, iface) is not None for name, (iface, _up) in me.addrs.items())


def _bgp_covers(proc: Proc, subnet: ipaddress.IPv4Network) -> bool:
    for ln in proc.body:
        rest = _starts(ln, "network")
        if not rest:
            continue
        mask = rest[2] if len(rest) >= 3 and rest[1].lower() == "mask" else None
        try:
            net = ipaddress.IPv4Network(f"{rest[0]}/{mask}" if mask else rest[0], strict=False)
        except ValueError:
            continue
        if net.supernet_of(subnet) if net.prefixlen <= subnet.prefixlen else False:
            return True
    return False


def _pair(
    routers: dict[str, Ios],
    subnet: ipaddress.IPv4Network,
    a: tuple[str, str, ipaddress.IPv4Interface],
    b: tuple[str, str, ipaddress.IPv4Interface],
    told: set[tuple[str, str, str]],
) -> list[Found]:
    found: list[Found] = []
    ends = (a, b)
    for kind in IGPS:
        if not routers[a[0]].runs(kind) or not routers[b[0]].runs(kind):
            continue
        cov = []
        for n, ifname, iface in ends:
            me = routers[n]
            cov.append({p.ident: (p, area) for p in me.runs(kind) if (area := me.covers(p, ifname, iface)) is not None})
        name = NAMES[kind]
        devs = (a[0], b[0])
        for (n, ifname, iface), mine, (o, _oif, _oip), theirs in ((a, cov[0], b, cov[1]), (b, cov[1], a, cov[0])):
            if theirs and not mine and (n, ifname, kind) not in told:
                told.add((n, ifname, kind))
                found.append(
                    (
                        f"{n} and {o} both run {name} and share {subnet}, but {n}'s {name} network statements "
                        f"don't cover {n}.{ifname} ({iface.ip})",
                        devs,
                    )
                )
        if not cov[0] or not cov[1]:
            continue
        found += _pair_more(routers, kind, subnet, (a, b), cov)
        side = f"{a[0]}.{a[1]} and {b[0]}.{b[1]} ({subnet})"
        if kind == "ospf":
            areas = [{area for _p, area in c.values()} for c in cov]
            if not areas[0] & areas[1]:
                found.append(
                    (
                        f"OSPF area mismatch on {side}: {a[0]} has it in area {', '.join(sorted(areas[0]))}, "
                        f"{b[0]} in area {', '.join(sorted(areas[1]))}",
                        devs,
                    )
                )
        if kind == "eigrp" and not set(cov[0]) & set(cov[1]):
            found.append(
                (
                    f"EIGRP AS mismatch on {side}: {a[0]} runs AS {', '.join(sorted(cov[0]))}, "
                    f"{b[0]} AS {', '.join(sorted(cov[1]))}",
                    devs,
                )
            )
        if kind == "rip":
            va = {routers[a[0]].rip_version(p) for p, _ in cov[0].values()}
            vb = {routers[b[0]].rip_version(p) for p, _ in cov[1].values()}
            per_port = any(_starts(ln, "ip", "rip") is not None for n, i, _x in ends for ln in routers[n].body(i))
            if va != vb and not per_port:
                say = {1: "version 1 (no `version 2`)", 2: "version 2"}
                found.append(
                    (
                        f"RIP version mismatch on {side}: {a[0]} runs {say[min(va)]}, {b[0]} runs {say[min(vb)]}",
                        devs,
                    )
                )
        for (n, ifname, _i), mine, (o, _oif, _oip) in ((a, cov[0], b), (b, cov[1], a)):
            for p, _area in mine.values():
                if routers[n].passive(p, ifname) and (n, ifname, "passive") not in told:
                    told.add((n, ifname, "passive"))
                    found.append(
                        (
                            f"{n}.{ifname} is a passive-interface under {p.label}, but {o} runs {name} "
                            f"on the other end ({subnet})",
                            devs,
                        )
                    )
    return found


# ---------------------------------------------------------------- more switching


def _mac(text: str) -> str:
    return "".join(c for c in text.lower() if c in "0123456789abcdef")


def _ports_more(net: Network, ios: dict[str, Ios], links: dict[tuple[str, str], Port]) -> list[Found]:
    """DTP that can't form a trunk, BPDU guard facing a switch, port security that locks out
    the host on the cable, sub-interfaces on an uncabled port, VTP mode text against <VTP>."""
    found: list[Found] = []
    for a, b in _switch_links(net, ios):
        ia, ib = ios[a.device.name], ios[b.device.name]
        ma, mb = ia.mode(a.name), ib.mode(b.name)
        ea, eb = f"{a.device.name}.{a.name}", f"{b.device.name}.{b.name}"
        devs = (a.device.name, b.device.name)
        if ma == mb == "dynamic auto":
            found.append((f"{ea} and {eb} are both `switchport mode dynamic auto`: neither end asks for a trunk", devs))
        for (p, mp, ip_), (q, mq, _iq) in (((a, ma, ia), (b, mb, ib)), ((b, mb, ib), (a, ma, ia))):
            if mp == "trunk" and ip_.says(p.name, "switchport", "nonegotiate") and (mq or "").startswith("dynamic"):
                found.append(
                    (
                        f"{p.device.name}.{p.name} is a trunk with `switchport nonegotiate` (no DTP), but "
                        f"{q.device.name}.{q.name} is `switchport mode {mq}`, which waits for DTP to make it a trunk",
                        devs,
                    )
                )
    for name, me in ios.items():
        d = me.dev
        if d.kind not in SWITCHES:
            continue
        for p in d:
            peer = links.get((name, p.name))
            if peer is None:
                continue
            here = f"{name}.{p.name}"
            if me.says(p.name, "spanning-tree", "bpduguard", "enable") and peer.device.kind in SWITCHES:
                found.append(
                    (
                        f"{here} has `spanning-tree bpduguard enable` but is cabled to {peer.device.name}.{peer.name}, "
                        "a switch, which sends BPDUs",
                        (name, peer.device.name),
                    )
                )
            if peer.device.has_ios or not me.says(p.name, "switchport", "port-security"):
                continue
            macs, most, violation = [], 1, "shutdown"
            for ln in me.body(p.name):
                rest = _starts(ln, "switchport", "port-security")
                if not rest:
                    continue
                low = [w.lower() for w in rest]
                if low[0] == "mac-address" and len(low) >= 2 and _mac(low[-1]) and len(_mac(low[-1])) == 12:
                    macs.append(rest[-1])
                elif low[0] == "maximum" and len(low) == 2 and low[1].isdigit():
                    most = int(low[1])
                elif low[0] == "violation" and len(low) == 2:
                    violation = low[1]
            host = _mac(peer.mac)
            if len(macs) >= most and host and host not in {_mac(m) for m in macs}:
                found.append(
                    (
                        f"{here} has port security for {', '.join(macs)} (maximum {most}, violation {violation}), "
                        f"but {peer.device.name} on its cable is {peer.mac}",
                        (name, peer.device.name),
                    )
                )
    for name, me in ios.items():
        d = me.dev
        for sub in me.bodies:
            parent = sub.split(".")[0]
            if "." not in sub or sub not in me.addrs or parent not in d.ports or links.get((name, parent)):
                continue
            tag = me.dot1q(sub)
            vlan = f"VLAN {tag[0]}, " if tag else ""
            found.append(
                (
                    f"{name}.{sub} ({vlan}{me.addrs[sub][0].with_prefixlen}) is on {parent}, which has no cable",
                    (name,),
                )
            )
        if d.kind in SWITCHES and d.vtp is not None and d.vtp.mode:
            for ln in d.running_config:
                words = ln.split()
                if len(words) == 3 and words[:2] == ["vtp", "mode"] and words[2] != d.vtp.mode:
                    found.append(
                        (
                            f"{name}'s config says `vtp mode {words[2]}`, but the VTP mode saved for it (the one "
                            f"Packet Tracer runs) is {d.vtp.mode}",
                            (name,),
                        )
                    )
    return found


# ---------------------------------------------------------------- access lists


PROTOS = {"ip": None, "icmp": 1, "tcp": 6, "udp": 17, "eigrp": 88, "ospf": 89, "gre": 47, "esp": 50, "ahp": 51}
PORT_NAMES = {"rip": 520, "www": 80, "telnet": 23, "ftp": 21, "smtp": 25, "domain": 53, "bootps": 67}
PORT_NAMES |= {"bootpc": 68, "tftp": 69, "pop3": 110, "snmp": 161, "ntp": 123, "22": 22}
ICMP = {"echo": 8, "echo-reply": 0, "unreachable": 3, "time-exceeded": 11, "redirect": 5, "traceroute": 30}


@dataclass(frozen=True)
class Packet:
    proto: int
    src: ipaddress.IPv4Address
    dst: ipaddress.IPv4Address
    dport: int = 0
    sport: int = 0
    icmp: int = -1


class Unknown(Exception):
    """An ACL line this reader doesn't follow: no verdict rather than a wrong one."""


def _addr(words: list[str]) -> tuple[Callable[[ipaddress.IPv4Address], bool], list[str]]:
    if not words:
        raise Unknown
    if words[0] == "any":
        return (lambda ip: True), words[1:]
    if words[0] == "host" and len(words) > 1 and (h := _ip(words[1])):
        return (lambda ip, h=h: ip == h), words[2:]
    a = _ip(words[0])
    if a is None:
        raise Unknown
    w = _ip(words[1]) if len(words) > 1 else None
    if w is None:  # a standard ACL's bare address is a host
        return (lambda ip, a=a: ip == a), words[1:]
    return (lambda ip, a=a, w=words[1]: _wild_match(ip, str(a), w)), words[2:]


def _port(words: list[str]) -> tuple[Callable[[int], bool], list[str]]:
    if not words or words[0] not in ("eq", "neq", "lt", "gt", "range"):
        return (lambda n: True), words

    def num(w: str) -> int:
        if w.isdigit():
            return int(w)
        if w in PORT_NAMES:
            return PORT_NAMES[w]
        raise Unknown

    op = words[0]
    if op == "range":
        lo, hi = num(words[1]), num(words[2])
        return (lambda n: lo <= n <= hi), words[3:]
    v = num(words[1])
    test = {"eq": lambda n: n == v, "neq": lambda n: n != v, "lt": lambda n: n < v, "gt": lambda n: n > v}[op]
    return test, words[2:]


def _entry(words: list[str], *, standard: bool) -> tuple[bool, Callable[[Packet], bool]]:
    """One ACL line after its name -> (permit?, matches)."""
    words = [w.lower() for w in words]
    if words and words[0].isdigit():  # a sequence number in a named ACL
        words = words[1:]
    if not words or words[0] not in ("permit", "deny"):
        raise Unknown
    permit, words = words[0] == "permit", words[1:]
    if standard:
        src, rest = _addr(words)
        if rest and rest != ["log"]:
            raise Unknown
        return permit, lambda p: src(p.src)
    if not words:
        raise Unknown
    proto_word = words[0]
    proto = int(proto_word) if proto_word.isdigit() else PROTOS.get(proto_word, -2)
    if proto == -2:
        raise Unknown
    src, words = _addr(words[1:])
    sport, words = _port(words) if proto in (6, 17) else ((lambda n: True), words)
    dst, words = _addr(words)
    dport, words = _port(words) if proto in (6, 17) else ((lambda n: True), words)
    icmp = -1
    if proto == 1 and words and words[0] in ICMP:
        icmp, words = ICMP[words[0]], words[1:]
    elif proto == 1 and words and words[0].isdigit():
        icmp, words = int(words[0]), words[1:]
    if [w for w in words if w != "log"]:
        raise Unknown  # established, tos, a second icmp code...

    def match(p: Packet) -> bool:
        return (
            (proto is None or p.proto == proto)
            and src(p.src)
            and dst(p.dst)
            and sport(p.sport)
            and dport(p.dport)
            and (icmp < 0 or p.icmp == icmp)
        )

    return permit, match


def _acls(d: Device) -> dict[str, list[tuple[bool, Callable[[Packet], bool]]] | None]:
    """ACL name -> its entries in order, or None if any line is beyond this reader."""
    raw: dict[str, list[tuple[bool, list[str]]]] = defaultdict(list)  # name -> [(standard, words)]
    for header, body in blocks(d.running_config):
        words = header.split()
        if len(words) >= 3 and words[0] == "access-list" and words[1].isdigit():
            n = int(words[1])
            raw[words[1]].append((n < 100 or 1300 <= n <= 1999, words[2:]))
        elif len(words) == 4 and words[:2] == ["ip", "access-list"] and words[2] in ("standard", "extended"):
            raw[words[3]] += [(words[2] == "standard", ln.split()) for ln in body if not ln.startswith("remark")]
    out: dict[str, list[tuple[bool, Callable[[Packet], bool]]] | None] = {}
    for name, lines in raw.items():
        try:
            kept = [(standard, w) for standard, w in lines if w and w[0] not in ("remark", "description")]
            out[name] = [_entry(w, standard=standard) for standard, w in kept]
        except (Unknown, IndexError, ValueError):
            out[name] = None
    return out


def _verdict(entries: list[tuple[bool, Callable[[Packet], bool]]], p: Packet) -> bool:
    return next((permit for permit, match in entries if match(p)), False)  # the implicit deny


def _applied(me: Ios, ifname: str, way: str) -> str | None:
    for ln in me.body(ifname):
        rest = _starts(ln, "ip", "access-group")
        if rest and len(rest) == 2 and rest[1].lower() == way:
            return rest[0]
    return None


_HELLO = {"rip": None, "ospf": (89, "224.0.0.5", 0), "eigrp": (88, "224.0.0.10", 0)}


def _routing_packet(kind: str, version: int, src: ipaddress.IPv4Address) -> Packet:
    if kind == "rip":
        dst = "224.0.0.9" if version == 2 else "255.255.255.255"
        return Packet(17, src, ipaddress.IPv4Address(dst), dport=520, sport=520)
    proto, dst, _ = _HELLO[kind] or (0, "0.0.0.0", 0)
    return Packet(proto, src, ipaddress.IPv4Address(dst))


def _ospf_link(me: Ios, proc: Proc, ifname: str, area: str) -> tuple[int, int, str, dict[str, str]]:
    """(hello, dead, authentication type, keys) for OSPF on one interface."""
    hello = dead = None
    auth, keys = "", {}
    for ln in proc.body:
        rest = _starts(ln, "area")
        if rest and len(rest) >= 2 and _area(rest[0]) == area and rest[1].lower() == "authentication":
            auth = "message-digest" if len(rest) > 2 and rest[2].lower() == "message-digest" else "plain"
    for ln in me.body(ifname):
        rest = _starts(ln, "ip", "ospf")
        if not rest:
            continue
        low = [w.lower() for w in rest]
        if low[0] == "hello-interval" and len(low) == 2 and low[1].isdigit():
            hello = int(low[1])
        elif low[0] == "dead-interval" and len(low) == 2 and low[1].isdigit():
            dead = int(low[1])
        elif low[0] == "authentication":
            auth = {1: "plain", 2: low[1] if len(low) == 2 else "?"}.get(len(low), "?")
            auth = "none" if auth == "null" else auth
        elif low[0] == "authentication-key" and len(rest) >= 2:
            keys["plain"] = rest[-1]
        elif low[0] == "message-digest-key" and len(rest) >= 4 and low[2] == "md5":
            keys[rest[1]] = rest[-1]
    hello = hello or 10
    return hello, dead or 4 * hello, auth or "none", keys


def _pair_more(
    routers: dict[str, Ios],
    kind: str,
    subnet: ipaddress.IPv4Network,
    ends: tuple[tuple[str, str, ipaddress.IPv4Interface], tuple[str, str, ipaddress.IPv4Interface]],
    cov: list[dict[str, tuple[Proc, str]]],
) -> list[Found]:
    """For two routers both running `kind` on a shared subnet: timers, authentication, and
    an inbound ACL that drops the neighbour's routing packets."""
    found: list[Found] = []
    (an, aif, _aip), (bn, bif, _bip) = ends
    devs = (an, bn)
    side = f"{an}.{aif} and {bn}.{bif} ({subnet})"
    if kind == "ospf":
        (pa, area_a), (pb, area_b) = next(iter(cov[0].values())), next(iter(cov[1].values()))
        # a network type changes the default timers: then compare only when neither sets one
        typed = any(_starts(ln, "ip", "ospf", "network") is not None for n, i, _x in ends for ln in routers[n].body(i))
        la, lb = _ospf_link(routers[an], pa, aif, area_a), _ospf_link(routers[bn], pb, bif, area_b)
        if la[:2] != lb[:2] and not typed:
            found.append(
                (
                    f"OSPF timers differ on {side}: {an} hello {la[0]} dead {la[1]}, {bn} hello {lb[0]} dead {lb[1]}",
                    devs,
                )
            )
        if la[2] != lb[2]:
            found.append((f"OSPF authentication differs on {side}: {an} {la[2]}, {bn} {lb[2]}", devs))
        elif la[2] == "message-digest" and not any(la[3].get(k) == v for k, v in lb[3].items() if k != "plain"):
            ka = ", ".join(f"key {k} {v!r}" for k, v in la[3].items() if k != "plain") or "no key"
            kb = ", ".join(f"key {k} {v!r}" for k, v in lb[3].items() if k != "plain") or "no key"
            found.append((f"OSPF MD5 keys differ on {side}: {an} has {ka}, {bn} {kb}", devs))
        elif la[2] == "plain" and la[3].get("plain") != lb[3].get("plain"):
            found.append(
                (
                    f"OSPF authentication keys differ on {side}: {an} {la[3].get('plain')!r}, "
                    f"{bn} {lb[3].get('plain')!r}",
                    devs,
                )
            )
    if kind == "ospf":
        from ._netsim import _stub

        (pa, area_a), (pb, area_b) = next(iter(cov[0].values())), next(iter(cov[1].values()))
        sa, sb = _stub(pa, area_a), _stub(pb, area_b)
        if area_a == area_b and sa != sb:
            found.append(
                (
                    f"OSPF area {area_a} is {sa or 'normal'} on {an} but {sb or 'normal'} on {bn}, "
                    f"across {side}: `area {area_a} {sa or sb}` has to be on both",
                    devs,
                )
            )
    if kind == "eigrp":
        from ._netsim import _k

        ka, kb = _k(next(iter(cov[0].values()))[0]), _k(next(iter(cov[1].values()))[0])
        if ka != kb:
            found.append((f"EIGRP K-values differ on {side}: {an} `metric weights {ka}`, {bn} `{kb}`", devs))
    for (n, ifname, _), (o, _oif, oip), theirs in ((ends[0], ends[1], cov[1]), (ends[1], ends[0], cov[0])):
        acl = _applied(routers[n], ifname, "in")
        entries = _acls(routers[n].dev).get(acl or "")
        if acl is None or entries is None:
            continue
        proc = next(iter(theirs.values()))[0]
        version = routers[o].rip_version(proc) if kind == "rip" else 0
        pkt = _routing_packet(kind, version, oip.ip)
        if not _verdict(entries, pkt):
            what = f"udp 520 to {pkt.dst}" if kind == "rip" else f"protocol {pkt.proto} to {pkt.dst}"
            found.append(
                (
                    f"{n}.{ifname} has `ip access-group {acl} in`, and ACL {acl} doesn't permit "
                    f"{NAMES[kind]} from {o} ({what} from {oip.ip})",
                    (n, o),
                )
            )
    return found


def _icmp_both_ways(net: Network, ios: dict[str, Ios]) -> list[Found]:
    """An ACL that lets hosts' pings through one way but drops the replies."""
    hosts: list[ipaddress.IPv4Address] = []
    for d in net.devices:
        if not d.has_ios:
            for p in d:
                if p.address:
                    with contextlib.suppress(ValueError):
                        hosts.append(ipaddress.IPv4Interface(p.address).ip)
    found: list[Found] = []
    for name, me in ios.items():
        acls = None
        for ifname, (iface, _up) in sorted(me.addrs.items()):
            here = [h for h in hosts if h in iface.network]
            away = [h for h in hosts if h not in iface.network]
            for way in ("in", "out"):
                acl = _applied(me, ifname, way)
                if acl is None or not here:
                    continue
                acls = acls if acls is not None else _acls(me.dev)
                entries = acls.get(acl)
                if entries is None:
                    continue
                bad = None
                for h in here:
                    for o in away:
                        src, dst = (h, o) if way == "in" else (o, h)
                        echo = _verdict(entries, Packet(1, src, dst, icmp=8))
                        reply = _verdict(entries, Packet(1, src, dst, icmp=0))
                        if echo and not reply:
                            bad = (src, dst)
                            break
                    if bad:
                        break
                if bad:
                    found.append(
                        (
                            f"{name}.{ifname} has `ip access-group {acl} {way}`, and ACL {acl} permits ICMP echo "
                            f"but not echo-reply from {bad[0]} to {bad[1]}: pings one way get no answer the other",
                            (name,),
                        )
                    )
    return found


def _serial(net: Network, ios: dict[str, Ios]) -> list[Found]:
    """Serial links whose two ends use different encapsulations (HDLC when not set)."""
    found: list[Found] = []
    for link in net.links:
        if link.cable != "serial":
            continue
        try:
            a, b = link.ports
        except PktError:
            continue
        if a.device.name not in ios or b.device.name not in ios:
            continue
        enc = []
        for p in (a, b):
            kind = "hdlc"
            for ln in ios[p.device.name].body(p.name):
                rest = _starts(ln, "encapsulation")
                if rest:
                    kind = rest[0].lower()
            enc.append(kind)
        if enc[0] != enc[1]:
            found.append(
                (
                    f"Serial encapsulation mismatch: {a.device.name}.{a.name} is {enc[0].upper()}, "
                    f"{b.device.name}.{b.name} is {enc[1].upper()} (HDLC when not set)",
                    (a.device.name, b.device.name),
                )
            )
    return found


# ---------------------------------------------------------------- third round: EtherChannel,
# native tags on routers, layer 3 switches, switch management


_LACP, _PAGP = {"active", "passive"}, {"auto", "desirable"}


def _group(me: Ios, port: str) -> tuple[str, str] | None:
    """(channel-group number, mode) of a member port, or None."""
    for ln in me.body(port):
        rest = _starts(ln, "channel-group")
        if rest and len(rest) >= 3 and rest[0].isdigit() and rest[1].lower() == "mode":
            return rest[0], rest[2].lower()
    return None


def _channels(net: Network, ios: dict[str, Ios]) -> list[Found]:
    """EtherChannel members whose two ends can't bundle, and members that differ from their
    Port-channel."""
    found: list[Found] = []
    bundles: dict[tuple[str, str, str, str, str, str, str], tuple[list[str], list[str]]] = {}
    for a, b in _switch_links(net, ios):
        ga, gb = _group(ios[a.device.name], a.name), _group(ios[b.device.name], b.name)
        if ga is None and gb is None:
            continue
        ea, eb = f"{a.device.name}.{a.name}", f"{b.device.name}.{b.name}"
        devs = (a.device.name, b.device.name)
        if ga is None or gb is None:
            inn, out = (ea, ga) if ga is not None else (eb, gb)
            outside = eb if ga is not None else ea
            assert out is not None
            found.append(
                (
                    f"{inn} is in `channel-group {out[0]} mode {out[1]}`, but {outside} at the other end of its "
                    "cable is in no channel-group",
                    devs,
                )
            )
            continue
        ma, mb = ga[1], gb[1]
        why = None
        if (ma == "on") != (mb == "on"):
            why = "`on` doesn't negotiate, and the other end waits for a protocol"
        elif {ma, mb} <= _LACP | _PAGP and ({ma, mb} & _LACP) and ({ma, mb} & _PAGP):
            why = "one end is LACP (active/passive), the other PAgP (desirable/auto)"
        elif ma == mb == "passive":
            why = "two LACP passive ends never start the negotiation"
        elif ma == mb == "auto":
            why = "two PAgP auto ends never start the negotiation"
        if why:
            key = (a.device.name, ga[0], ma, b.device.name, gb[0], mb, why)
            bundles.setdefault(key, ([], []))
            bundles[key][0].append(a.name)
            bundles[key][1].append(b.name)
    for (da, na, ma, db, nb, mb, why), (pa, pb) in bundles.items():
        found.append(
            (
                f"EtherChannel mismatch: {da}.{', '.join(pa)} `channel-group {na} mode {ma}` and "
                f"{db}.{', '.join(pb)} `channel-group {nb} mode {mb}`: {why}",
                (da, db),
            )
        )
    for name, me in ios.items():
        if me.dev.kind not in SWITCHES:
            continue
        for port in me.bodies:
            g = _group(me, port)
            if g is None or f"Port-channel{g[0]}" not in me.bodies:
                continue
            po = f"Port-channel{g[0]}"
            diffs = []
            if me.mode(port) != me.mode(po):
                diffs.append(f"mode {me.mode(port) or 'not set'} against {me.mode(po) or 'not set'}")
            if me.native(port) != me.native(po):
                diffs.append(f"native VLAN {me.native(port)} against {me.native(po)}")
            ap, apo = me.allowed(port), me.allowed(po)
            if (ap and ap[0]) != (apo and apo[0]):
                diffs.append(
                    f"`{ap[1] if ap else 'all VLANs allowed'}` against `{apo[1] if apo else 'all VLANs allowed'}`"
                )
            if diffs:
                found.append((f"{name}.{port} differs from its {po}: {'; '.join(diffs)}", (name,)))
    return found


def _third(net: Network, ios: dict[str, Ios], links: dict[tuple[str, str], Port]) -> list[Found]:
    found: list[Found] = []
    # a router tags VLAN N on a trunk whose native VLAN is N: the switch sends N untagged
    for r, s in _stick_links(net, ios):
        ir, isw = ios[r.device.name], ios[s.device.name]
        if isw.mode(s.name) == "access":
            continue
        native = isw.native(s.name)
        for tag, sub in ir.tags(r.name).items():
            if tag == native and not (ir.dot1q(sub) or (0, False))[1]:
                found.append(
                    (
                        f"{r.device.name}.{sub} expects VLAN {tag} tagged (`encapsulation dot1Q {tag}`), but "
                        f"{s.device.name}.{s.name} has native VLAN {native}, which it sends untagged",
                        (r.device.name, s.device.name),
                    )
                )
    for name, me in ios.items():
        d = me.dev
        if d.kind not in SWITCHES:
            continue
        routing = any(ln.strip() == "ip routing" for ln in d.running_config)
        # a switchport given an address; a routed port facing a trunk
        for port in me.bodies:
            if port not in d.ports:
                continue
            addressed = any(_starts(ln, "ip", "address") for ln in me.body(port))
            if addressed and not me.routed(port):
                found.append((f"{name}.{port} has `ip address` but is a switchport (no `no switchport`)", (name,)))
            peer = links.get((name, port))
            if me.routed(port) and peer is not None and peer.device.name in ios:
                pi = ios[peer.device.name]
                if _is_switch(ios, peer.device) and not pi.routed(peer.name) and pi.mode(peer.name) == "trunk":
                    found.append(
                        (
                            f"{name}.{port} is a routed port (`no switchport`), but {peer.device.name}.{peer.name} "
                            "at the other end is a trunk",
                            (name, peer.device.name),
                        )
                    )
        svis = [n for n, (_i, up) in me.addrs.items() if n.startswith("Vlan") and up]
        routed = [p for p in me.addrs if p in d.ports and me.routed(p)]
        if d.kind == "MultiLayerSwitch" and not routing and (len(svis) > 1 or routed):
            users = sorted(
                h.name
                for h in net.devices
                if not h.has_ios and h.gateway and any(str(me.addrs[n][0].ip) == h.gateway for n in svis + routed)
            )
            if users:
                found.append(
                    (
                        f"{name} has no `ip routing`, but {', '.join(users)} use its interfaces as their gateway",
                        (name,),
                    )
                )
        # switch management: ip default-gateway on the management subnet, owned by someone
        if not routing:
            for ln in d.running_config:
                words = ln.split()
                if words[:2] != ["ip", "default-gateway"] or len(words) != 3 or (gw := _ip(words[2])) is None:
                    continue
                if not svis:
                    continue
                nets = [me.addrs[n][0].network for n in svis]
                if not any(gw in n for n in nets):
                    found.append(
                        (
                            f"{name}: `ip default-gateway {gw}` is outside its management subnet "
                            f"({', '.join(str(n) for n in nets)})",
                            (name,),
                        )
                    )
                elif not any(gw == i.ip for other in ios.values() for i, _u in other.addrs.values()) and not any(
                    _ip(w) == gw
                    for other in ios.values()
                    for b in other.bodies.values()
                    for ln2 in b
                    for w in ln2.split()[-1:]
                    if ln2.split()[:1] in (["standby"], ["vrrp"], ["glbp"])
                ):
                    found.append((f"{name}: `ip default-gateway {gw}`: no device in the file has {gw}", (name,)))
    return found


_NAMES = {"straight": "straight-through", "cross": "cross-over"}


def _cables(net: Network) -> list[Found]:
    """A copper cable of the wrong kind. The kind each pair of ports needs is the one
    `connect()` picks, each seen bringing a link up in Packet Tracer 8.2 (docs/packet-tracer.md);
    gigabit ports came up on either, so a link with gigabit at both ends is left alone."""
    found: list[Found] = []
    for link in net.links:
        if link.cable not in _NAMES:
            continue
        try:
            a, b = link.ports
        except PktError:
            continue
        if a.type == b.type == "eCopperGigabitEthernet":
            continue
        want = net.auto_cable(a, b)
        if want in _NAMES and want != link.cable:
            found.append(
                (
                    f"{a.device.name}.{a.name} to {b.device.name}.{b.name} is a {_NAMES[link.cable]} cable; "
                    f"Packet Tracer brings this link up only with a {_NAMES[want]}",
                    (a.device.name, b.device.name),
                )
            )
    return found


# ---------------------------------------------------------------- fifth round


def _physical(net: Network, ios: dict[str, Ios]) -> list[Found]:
    """Powered-off devices that others depend on, and config or cables for ports a module
    that isn't fitted would have."""
    found: list[Found] = []
    for d in net.devices:
        if (d.engine.findtext("POWER") or "true").lower() != "false":
            continue
        cabled = sorted(
            {e.device for link in net.links for e in link.ends if d.name in {x.device for x in link.ends}} - {d.name}
        )
        users = sorted(
            h.name
            for h in net.devices
            if not h.has_ios
            and h.gateway
            and d.has_ios
            and any(i.ip == _ip(h.gateway) for i, _u in ios[d.name].addrs.values())
        )
        if cabled or users:
            who = ", ".join(users) if users else ", ".join(cabled)
            why = "is the gateway of" if users else "is cabled to"
            found.append((f"{d.name} is powered off, and it {why} {who}: nothing passes through it", (d.name,)))
    # a host with its IP settings filled in but no cable at all (its switch port may be gone)
    for d in net.devices:
        if d.has_ios or d.kind not in ("Pc", "Laptop", "Server", "Printer"):
            continue
        wired = [p for p in d if p.type.startswith(("eCopper", "eFiber"))]
        if not wired or any(p.link for p in d) or any(d.name in {e.device for e in ln.ends} for ln in net.links):
            continue  # cabled, or a cable that names it but can't be followed (told elsewhere)
        try:
            mine = next(ipaddress.IPv4Interface(a) for p in wired if (a := p.address) is not None)
        except (StopIteration, ValueError):
            continue  # no address, or one that isn't IPv4 (told elsewhere)
        near: set[str] = set()
        for h in net.devices:
            if h is d or h.has_ios:
                continue
            for p in h:
                with contextlib.suppress(ValueError):
                    if (a := p.address) and ipaddress.IPv4Interface(a).ip in mine.network and p.peer is not None:
                        near.add(p.peer.device.name)
        where = f"; the rest of {mine.network} is cabled to {', '.join(sorted(near))}" if near else ""
        found.append((f"{d.name} has IP settings ({mine.with_prefixlen}) but no cable{where}", (d.name, *sorted(near))))
    # a router with empty card slots and no serial port, whose routing statement matches none of
    # its interfaces but does cover another router's addressed serial port that has no cable:
    # the card (and the cable with it) is what's missing
    for name, me in ios.items():
        d = me.dev
        if d.kind != "Router" or any(p.name.startswith("Serial") for p in d) or not d.free_slots():
            continue
        held = [i for i, _u in me.addrs.values()]
        for proc in me.procs:
            if proc.kind not in IGPS:
                continue
            for ln in proc.body:
                if not _starts(ln, "network"):
                    continue
                probe = Proc(proc.kind, proc.ident, proc.header, [ln])
                if any(me.covers(probe, "", i) is not None for i in held):
                    continue
                loose = [
                    f"{o}.{port} ({iface.with_prefixlen})"
                    for o, them in sorted(ios.items())
                    if o != name and them.dev.kind == "Router"
                    for port, (iface, _up) in sorted(them.addrs.items())
                    if port.startswith("Serial")
                    and net.link_at(o, port) is None
                    and me.covers(probe, "", iface) is not None
                ]
                if loose:
                    found.append(
                        (
                            f"{name} has no serial port (no serial card in its empty slots), but "
                            f"`{ln.strip()}` under {proc.label} matches none of its interfaces and covers "
                            f"{', '.join(loose)}, which has no cable",
                            (name, *(x.split(".")[0] for x in loose)),
                        )
                    )
    found += _transit_stubs(net, ios)
    for name, me in ios.items():
        d = me.dev
        for port, body in me.bodies.items():
            phys = port.split(".")[0]
            if phys.startswith(("Vlan", "Loopback", "Port-channel", "Tunnel", "Null", "Virtual", "Dialer")):
                continue
            if phys in d.ports:
                continue
            if not any(ln.startswith(("ip address", "encapsulation", "clock rate")) for ln in body):
                continue
            found.append(
                (
                    f"{name} has no {phys} (no module fitted for it), but its config has `interface {port}` "
                    "with settings that go nowhere",
                    (name,),
                )
            )
    return found


def _transit_stubs(net: Network, ios: dict[str, Ios]) -> list[Found]:
    """`eigrp stub` on a router other EIGRP routers depend on: a stub doesn't pass on routes it
    learns, so a router reached only through it is cut off from the rest. Judged by cabling
    (routers cabled together with a shared AS), whatever the links' addressing, so a dual-homed
    branch stub, which nothing sits behind, isn't reported."""
    found: list[Found] = []
    asn = {n: {p.ident for p in me.runs("eigrp")} for n, me in ios.items() if me.dev.kind == "Router"}
    edges: dict[str, set[str]] = defaultdict(set)
    for link in net.links:
        try:
            a, b = link.ports
        except PktError:
            continue
        x, y = a.device.name, b.device.name
        if x != y and asn.get(x, set()) & asn.get(y, set()):
            edges[x].add(y)
            edges[y].add(x)

    def reach(start: str, without: str) -> set[str]:
        seen: set[str] = {start}
        todo = [start]
        while todo:
            for nb in edges[todo.pop()] - seen - {without}:
                seen.add(nb)
                todo.append(nb)
        return seen

    for name, me in sorted(ios.items()):
        for proc in me.runs("eigrp"):
            line = next((ln.strip() for ln in proc.body if _starts(ln, "eigrp", "stub") is not None), None)
            if line is None or "leak-map" in line.split() or len(edges[name]) < 2:
                continue
            pieces: list[set[str]] = []
            for nb in sorted(edges[name]):
                if not any(nb in pc for pc in pieces):
                    pieces.append(reach(nb, name))
            if len(pieces) < 2:
                continue
            sizes = [len(pc) for pc in pieces]
            behind = sorted(pieces[sizes.index(min(sizes))])
            found.append(
                (
                    f"{name} has `{line}` under {proc.label}, but it sits between EIGRP routers: "
                    f"{', '.join(behind)} {'reaches' if len(behind) == 1 else 'reach'} the rest only through it, "
                    "and a stub doesn't pass on routes it learns",
                    (name, *behind),
                )
            )
    return found


def _serial_masks(net: Network, ios: dict[str, Ios]) -> list[Found]:
    """Both ends of a serial cable with the same mask wider than /30, where most of the file's
    other addressed serial ports are /30: the two ends agree, so no subnet check notices, but
    the link was meant to be a /30 like the rest (and is often a duplicate address too)."""
    found: list[Found] = []
    serial = {
        (n, port): iface
        for n, me in ios.items()
        if me.dev.kind == "Router"
        for port, (iface, _u) in me.addrs.items()
        if port.startswith("Serial") and "." not in port
    }
    for link in net.links:
        try:
            a, b = link.ports
        except PktError:
            continue
        ka, kb = (a.device.name, a.name), (b.device.name, b.name)
        if ka not in serial or kb not in serial:
            continue
        ia, ib = serial[ka], serial[kb]
        if ia.network.prefixlen != ib.network.prefixlen or ia.network.prefixlen >= 30:
            continue
        others = [i.network.prefixlen for k, i in serial.items() if k not in (ka, kb)]
        thirty = others.count(30)
        if thirty < 3 or thirty * 2 <= len(others):
            continue
        found.append(
            (
                f"{a.device.name}.{a.name} ({ia.with_prefixlen}) and {b.device.name}.{b.name} "
                f"({ib.with_prefixlen}) are both /{ia.network.prefixlen} on a serial link, where {thirty} of "
                f"the file's other {len(others)} addressed serial ports are /30",
                (a.device.name, b.device.name),
            )
        )
    return found


def _statements(ios: dict[str, Ios]) -> list[Found]:
    """A `network` statement that matches none of its router's interfaces."""
    found: list[Found] = []
    for name, me in ios.items():
        ifaces = [i for i, _u in me.addrs.values()]
        for body in me.bodies.values():  # secondary addresses count too
            for b in body:
                w = b.split()
                if w[:2] == ["ip", "address"] and w[-1:] == ["secondary"] and len(w) == 5:
                    with contextlib.suppress(ValueError):
                        ifaces.append(ipaddress.IPv4Interface(f"{w[2]}/{w[3]}"))
        for proc in me.procs:
            if proc.kind not in IGPS:
                continue
            for ln in proc.body:
                rest = _starts(ln, "network")
                if not rest:
                    continue
                probe = Proc(proc.kind, proc.ident, proc.header, [ln])
                if any(me.covers(probe, "", i) is not None for i in ifaces):
                    continue
                found.append(
                    (
                        f"{name}: `{ln.strip()}` under {proc.label} matches none of {name}'s interfaces",
                        (name,),
                    )
                )
    return found


def _protocol_facts(net: Network, ios: dict[str, Ios]) -> list[Found]:
    """Across a cable between two routers, whatever its addressing: EIGRP AS numbers that
    differ, and a link each end runs a different protocol on, with none in common."""
    found: list[Found] = []
    told: set[frozenset[str]] = set()
    for link in net.links:
        try:
            a, b = link.ports
        except PktError:
            continue
        ia, ib = ios.get(a.device.name), ios.get(b.device.name)
        if ia is None or ib is None or a.device.kind != "Router" or b.device.kind != "Router":
            continue
        key = frozenset((a.device.name, b.device.name))
        ea, eb = {p.ident for p in ia.runs("eigrp")}, {p.ident for p in ib.runs("eigrp")}
        oa, ob = _ospf_areas(ia, a.name), _ospf_areas(ib, b.name)
        if (
            oa
            and ob
            and not oa & ob
            and not (
                a.name in ia.addrs and b.name in ib.addrs and ia.addrs[a.name][0].network == ib.addrs[b.name][0].network
            )
        ):
            found.append(
                (
                    f"OSPF area differs across the cable {a.device.name}.{a.name} to {b.device.name}.{b.name}: "
                    f"{a.device.name} has it in area {', '.join(sorted(oa))}, {b.device.name} in area "
                    f"{', '.join(sorted(ob))} (and the two ends aren't in one subnet yet)",
                    (a.device.name, b.device.name),
                )
            )
        # one end has no address in the link's subnet yet (none, or another subnet): the area its
        # own statements would give the far end's subnet, against the area the far end uses
        for p, q, ip_, iq, op, oq in ((a, b, ia, ib, oa, ob), (b, a, ib, ia, ob, oa)):
            if op or not oq or q.name not in iq.addrs:
                continue
            far = iq.addrs[q.name][0]
            if p.name in ip_.addrs and ip_.addrs[p.name][0].network == far.network:
                continue
            would = {x for pr in ip_.runs("ospf") if (x := ip_.covers(pr, p.name, far)) is not None}
            if would and not would & oq:
                found.append(
                    (
                        f"OSPF area differs across the cable {p.device.name}.{p.name} to {q.device.name}.{q.name}: "
                        f"{q.device.name} has {far.network} in area {', '.join(sorted(oq))}, but {p.device.name}'s "
                        f"OSPF statements put it in area {', '.join(sorted(would))} ({p.device.name}.{p.name} "
                        "has no address in it yet)",
                        (p.device.name, q.device.name),
                    )
                )
        # an addressed link both ends' EIGRP covers is reported by the per-subnet check (PT0801)
        covered_both = (
            a.name in ia.addrs
            and b.name in ib.addrs
            and ia.addrs[a.name][0].network == ib.addrs[b.name][0].network
            and any(ia.covers(p, a.name, ia.addrs[a.name][0]) is not None for p in ia.runs("eigrp"))
            and any(ib.covers(p, b.name, ib.addrs[b.name][0]) is not None for p in ib.runs("eigrp"))
        )
        if ea and eb and not ea & eb and key not in told and not covered_both:
            told.add(key)
            state = "" if a.name in ia.addrs and b.name in ib.addrs else " once the link is addressed"
            found.append(
                (
                    f"EIGRP AS differs across the cable {a.device.name}.{a.name} to {b.device.name}.{b.name}: "
                    f"{a.device.name} runs AS {', '.join(sorted(ea))}, {b.device.name} AS {', '.join(sorted(eb))}, "
                    f"so they won't become neighbours{state}",
                    (a.device.name, b.device.name),
                )
            )

        def on_link(me: Ios, port: Port) -> set[str]:
            if port.name not in me.addrs:
                return set()
            i = me.addrs[port.name][0]
            return {p.kind for p in me.procs if p.kind in IGPS and me.covers(p, port.name, i) is not None}

        ka, kb = on_link(ia, a), on_link(ib, b)
        if _static_over(ia, a, ib, b) or _static_over(ib, b, ia, a):
            continue  # static routes carry traffic over this link instead: by design
        runs_a = {p.kind for p in ia.procs if p.kind in IGPS}
        runs_b = {p.kind for p in ib.procs if p.kind in IGPS}
        if ka and runs_b and not (ka & runs_b) and not (kb & runs_a):
            found.append(
                (
                    f"{a.device.name}.{a.name} runs {', '.join(NAMES[k] for k in sorted(ka))} towards "
                    f"{b.device.name}, which runs only {', '.join(NAMES[k] for k in sorted(runs_b))}: "
                    "they share no routing protocol on this cable",
                    (a.device.name, b.device.name),
                )
            )
    return found


def _ospf_areas(me: Ios, port: str) -> set[str]:
    if port not in me.addrs:
        return set()
    i = me.addrs[port][0]
    return {a for p in me.runs("ospf") if (a := me.covers(p, port, i)) is not None}


def _static_over(me: Ios, port: Port, them: Ios, far: Port) -> bool:
    """A static route on `me` out of `port`, or to the far end's address."""
    far_ip = them.addrs[far.name][0].ip if far.name in them.addrs else None
    for _prefix, line in me.statics:
        w = line.split()[4:]
        if not w:
            continue
        if _ip(w[0]) is not None and _ip(w[0]) == far_ip:
            return True
        if _ip(w[0]) is None and _canon(w[0]) == port.name:
            return True
    return False


def _defaults(net: Network, ios: dict[str, Ios]) -> list[Found]:
    """`default-information originate` with no default to send, and a default route that
    stays on its router while the rest of its OSPF network has none."""
    del net
    found: list[Found] = []
    has_default = {n for n, me in ios.items() if any(prefix.prefixlen == 0 for prefix, _ln in me.statics)}
    ospf = [n for n, me in ios.items() if me.runs("ospf")]
    originators = [
        n
        for n in ospf
        if any(
            _starts(ln, "default-information", "originate") is not None for p in ios[n].runs("ospf") for ln in p.body
        )
    ]
    for name in sorted(has_default & set(ospf)):
        if originators or len(ospf) < 2:
            continue
        line = next(ln for prefix, ln in ios[name].statics if prefix.prefixlen == 0)
        if any(o != name and any(prefix.prefixlen == 0 for prefix, _l in ios[o].statics) for o in ospf):
            continue  # the others have defaults of their own
        found.append(
            (
                f"{name} has `{line}` but doesn't originate it into OSPF (no `default-information originate`), "
                "and no other OSPF router has a default",
                (name,),
            )
        )
    return found


def _subnets_keyword(ios: dict[str, Ios]) -> list[Found]:
    """`redistribute rip|eigrp|static|connected` into OSPF without `subnets` when the routes
    it would bring in are subnets (only classful networks go in without it)."""
    found: list[Found] = []
    for name, me in ios.items():
        for proc in me.runs("ospf"):
            for ln in proc.body:
                w = ln.split()
                if w[:1] != ["redistribute"] or len(w) < 2 or "subnets" in w:
                    continue
                src = w[1]
                nets: list[ipaddress.IPv4Network] = []
                if src in IGPS:
                    for p in me.runs(src):
                        nets += [i.network for i, _u in me.addrs.values() if me.covers(p, "", i) is not None]
                elif src == "connected":
                    nets = [i.network for i, _u in me.addrs.values()]
                elif src == "static":
                    nets = [prefix for prefix, _l in me.statics if prefix.prefixlen]
                sub = [n for n in nets if n != _classful(n.network_address)]
                if sub:
                    found.append(
                        (
                            f"{name}: `{ln.strip()}` under {proc.label} has no `subnets`, so subnets such as "
                            f"{sub[0]} stay out of OSPF",
                            (name,),
                        )
                    )
    return found


def startup_config(d: Device) -> list[str] | None:
    """The config a device boots with: a switch's flash:config.text when it has one (Packet
    Tracer boots from it), else the saved startup-config; None when nothing is saved."""
    for f in d.engine.iter("FILE"):
        cfg = f.find("FILE_CONTENT/CONFIG")
        if f.findtext("NAME") == "config.text" and cfg is not None:
            return [ln.text or "" for ln in cfg.findall("LINE")]
    el = d.engine.find("STARTUPCONFIG")
    if el is None:
        return None
    lines = [ln.text or "" for ln in el.findall("LINE")]
    return lines if any(ln.strip() not in ("", "!", "end") for ln in lines) else None


# lines the two configs differ on without meaning anything: IOS's own defaults, which one copy
# spells out and the other leaves out, and the licence line with the device's serial number
_SAME = {"no shutdown", "duplex auto", "speed auto", "no ip address", "clock rate 2000000"}


def _meaningful(lines: list[str]) -> list[str]:
    out = []
    for header, body in blocks([ln.rstrip() for ln in lines]):
        if header == "end" or header.startswith(("version", "Building", "license udi", "Current configuration")):
            continue
        kept = [b for b in body if b not in _SAME]
        if header.startswith("interface ") and not kept:
            continue
        out += [header] + [" " + b for b in kept]
    return out


def _saved(ios: dict[str, Ios]) -> list[Found]:
    """What a reload would bring back: nothing saved, a startup-config that differs, a config
    register that skips it, a boot image that isn't in flash."""
    found: list[Found] = []
    for name, me in ios.items():
        d = me.dev
        if d.kind not in ("Router", "Switch", "MultiLayerSwitch"):
            continue
        running = _meaningful(d.running_config)
        named = any(ln.startswith("hostname ") and ln.split()[1:2] not in (["Router"], ["Switch"]) for ln in running)
        configured = bool(me.addrs) or bool(me.procs) or named
        start = startup_config(d)
        if start is None:
            if configured:
                found.append(
                    (
                        f"{name} has nothing saved: a reload loses its whole config (`copy running-config "
                        "startup-config`)",
                        (name,),
                    )
                )
        else:
            diff = _config_diff(running, _meaningful(start))
            if diff:
                shown = "; ".join(diff[:6]) + (f"; and {len(diff) - 6} more" if len(diff) > 6 else "")
                found.append(
                    (
                        f"{name}'s startup-config differs from its running-config ({shown}): a reload goes back "
                        "to the saved one (`copy running-config startup-config`)",
                        (name,),
                    )
                )
        for tag in ("CONFIG_REGISTER", "NEXT_CONFIG_REGISTER"):
            value = (d.engine.findtext(tag) or "").strip()
            if value.isdigit() and int(value) != 0x2102 and d.kind == "Router":
                found.append(
                    (
                        f"{name}'s config register is {int(value):#06x}, not 0x2102"
                        + (": 0x2142 ignores the startup-config at boot" if int(value) & 0x40 else "")
                        + " (`config-register 0x2102`)",
                        (name,),
                    )
                )
                break
        files = {(f.findtext("NAME") or "") for f in d.engine.iter("FILE")}
        for ln in running:
            w = ln.split()
            if w[:2] == ["boot", "system"] and len(w) >= 3:
                image = w[-1].split(":")[-1].lstrip("/")
                if files and image not in files:
                    found.append((f"{name}: `{ln.strip()}` names {image}, which isn't in flash", (name,)))
    return found


def _config_diff(running: list[str], start: list[str]) -> list[str]:
    """Lines only one side has, by section: '+ under interface Gi0/0: ip address ...' (running
    only) or '- ...' (startup only)."""

    def keyed(lines: list[str]) -> set[str]:
        out = set()
        for header, body in blocks(lines):
            out.add(header)
            out |= {f"{header} :: {b}" for b in body}
        return out

    r, s = keyed(running), keyed(start)
    out = []
    for sign, only in (("+", sorted(r - s)), ("-", sorted(s - r))):
        for k in only:
            head, _, body = k.partition(" :: ")
            what = "running only" if sign == "+" else "saved only"
            out.append(f"{what}: `{body}` under `{head}`" if body else f"{what}: `{head}`")
    return out


def _odds(net: Network, ios: dict[str, Ios], links: dict[tuple[str, str], Port]) -> list[Found]:
    """A host with no network card, a host on a trunk port, a switch's management SVI shut,
    and RIP auto-summary where a classful network is split."""
    found: list[Found] = []
    for d in net.devices:
        if d.has_ios or d.kind not in ("Pc", "Laptop", "Server", "Printer"):
            continue
        wired = [p for p in d if p.type.startswith(("eCopper", "eFiber"))]
        if not wired and not any(p.link for p in d):
            found.append((f"{d.name} has no network card (no Ethernet port), so it can't be cabled", (d.name,)))
        for p in wired:
            sw = links.get((d.name, p.name))
            if sw is None or not _is_switch(ios, sw.device):
                continue
            me = ios[sw.device.name]
            if me.mode(sw.name) == "trunk" and not me.routed(sw.name):
                found.append(
                    (
                        f"{d.name} is cabled to {sw.device.name}.{sw.name}, which is a trunk; a host needs an "
                        "access port in its VLAN",
                        (d.name, sw.device.name),
                    )
                )
    for name, me in ios.items():
        d = me.dev
        if d.kind != "Switch":
            continue
        gw = next(
            (
                _ip(ln.split()[2])
                for ln in d.running_config
                if ln.split()[:2] == ["ip", "default-gateway"] and len(ln.split()) == 3
            ),
            None,
        )
        for port, (iface, up) in me.addrs.items():
            if port.startswith("Vlan") and not up and gw is not None and gw in iface.network:
                found.append(
                    (
                        f"{name}.{port} ({iface.with_prefixlen}), its management interface, is shut down, so "
                        f"{name} can't be reached (`ip default-gateway {gw}` is in its subnet)",
                        (name,),
                    )
                )
    # RIP auto-summary across a split classful network. Routers with subnets of a major
    # network are joined when they share one of its subnets (any of their addresses in it
    # overlap, whatever the RIP network statements or masks say: a cable or switch sits between
    # them). The network is split only if that leaves more than one piece AND some two pieces
    # are reached from each other over other networks; only a router that summarises at a
    # border (it has the major network and another one) can do harm. Version 1 always
    # summarises at the classful boundary, `no auto-summary` or not.
    rip = {n: me for n, me in ios.items() if me.runs("rip")}
    v1 = {n for n, me in rip.items() if all(me.rip_version(p) == 1 for p in me.runs("rip"))}
    # auto-summary on: no `no auto-summary`, whatever the version. A version 1 router with `no
    # auto-summary` still summarises, but when some router runs version 2 the version mismatch
    # names it already, so it's told here only in an all version 1 file.
    auto = {
        n
        for n, me in rip.items()
        if not any(_starts(ln, "no", "auto-summary") == [] for p in me.runs("rip") for ln in p.body)
    }
    v1 = v1 - auto if len(v1) == len(rip) else set()
    covered: dict[str, list[ipaddress.IPv4Interface]] = {
        n: [i for i, _u in me.addrs.values() if any(me.covers(p, "", i) is not None for p in me.runs("rip"))]
        for n, me in rip.items()
    }
    every: dict[str, list[ipaddress.IPv4Interface]] = {n: [i for i, _u in me.addrs.values()] for n, me in ios.items()}
    majors: dict[ipaddress.IPv4Network, set[str]] = defaultdict(set)
    for n, ifaces in covered.items():
        for i in ifaces:
            if i.network != _classful(i.ip):
                majors[_classful(i.ip)].add(n)

    def joined(names: list[str], major: ipaddress.IPv4Network, *, inside: bool) -> dict[str, str]:
        """Union-find over `names`: two join when an interface of each overlaps, counting only
        interfaces in `major` (inside) or only those outside it."""

        def keep(i: ipaddress.IPv4Interface) -> bool:
            return (i.ip in major) == inside

        u = {n: n for n in names}
        if not inside:
            # outside the major network, the cabling joins too, whatever the links' addressing
            # or state (a broken link between pieces doesn't stop them being split by it)
            u.update({d.name: d.name for d in net.devices})

        def find(x: str) -> str:
            while u[x] != x:
                x = u[x]
            return x

        for k, a in enumerate(names):
            for b in names[k + 1 :]:
                if any(i.network.overlaps(j.network) for i in every[a] if keep(i) for j in every[b] if keep(j)):
                    u[find(b)] = find(a)
        if not inside:
            for link in net.links:
                try:
                    pa, pb = link.ports
                except PktError:
                    continue
                if any(
                    (me := ios.get(pt.device.name)) is not None
                    and pt.name in me.addrs
                    and me.addrs[pt.name][0].ip in major
                    for pt in (pa, pb)
                ):
                    continue
                u[find(pb.device.name)] = find(pa.device.name)
        return {n: find(n) for n in names}

    for major, having in majors.items():
        if len(having) < 2:
            continue
        inside = sorted(n for n in every if any(i.ip in major for i in every[n]))
        piece = joined(inside, major, inside=True)
        groups: dict[str, list[str]] = defaultdict(list)
        for n in sorted(having):
            groups[piece[n]].append(n)
        if len(groups) < 2:
            continue
        # the pieces must reach each other over other networks, or nothing sits between them
        outside = joined(sorted(every), major, inside=False)
        reach: dict[str, set[str]] = defaultdict(set)
        for root, members in groups.items():
            for m in members:
                reach[outside[m]].add(root)
        if not any(len(roots) > 1 for roots in reach.values()):
            continue
        parts = " | ".join(", ".join(g) for g in groups.values())
        border = [n for n in having if any(i.ip not in major for i in covered[n])]
        if culprits := sorted(n for n in border if n in auto):
            found.append(
                (
                    f"{major} is split by other networks ({parts}), and {', '.join(culprits)} "
                    f"{'runs' if len(culprits) == 1 else 'run'} RIP with auto-summary on (no `no auto-summary`), "
                    "so each advertises the whole of it",
                    tuple(culprits),
                )
            )
        if culprits := sorted(n for n in border if n in v1):
            found.append(
                (
                    f"{major} is split by other networks ({parts}), and {', '.join(culprits)} "
                    f"{'runs' if len(culprits) == 1 else 'run'} RIP version 1, which always summarises at the "
                    "classful boundary, so each advertises "
                    "the whole of it",
                    tuple(culprits),
                )
            )
    return found


def idle_origination(net: Network) -> list[Found]:
    """`default-information originate` on a router with no default to send: harmless (it sends
    nothing), so it's listed with the hardening notes, not as a fault."""
    found: list[Found] = []
    for d in net.devices:
        if not d.has_ios:
            continue
        me = Ios.read(d)
        if any(prefix.prefixlen == 0 for prefix, _ln in me.statics):
            continue
        for proc in me.runs("ospf"):
            line = next((ln for ln in proc.body if _starts(ln, "default-information", "originate") is not None), None)
            if line is not None and "always" not in line.split():
                found.append(
                    (
                        f"{d.name}: `{line.strip()}` under {proc.label}, but {d.name} has no default route to send "
                        "(and no `always`)",
                        (d.name,),
                    )
                )
    return found
