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
from collections.abc import Iterable
from dataclasses import dataclass, field

from ._errors import FileFormatError, PktError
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
        """'trunk', 'access' or None (not set: the switch negotiates)."""
        mode = None
        for ln in self.body(port):
            rest = _starts(ln, "switchport", "mode")
            if rest and len(rest) == 1:
                mode = next((m for m in ("trunk", "access") if m.startswith(rest[0].lower())), None)
        return mode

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


def check(net: Network) -> list[Found]:
    """Every contradiction this module knows, in a stable order."""
    ios = {d.name: Ios.read(d) for d in net.devices if d.has_ios}
    links: dict[tuple[str, str], Port] = {}  # (device, port) -> the port at the far end
    for link in net.links:
        try:
            a, b = link.ports
        except FileFormatError:  # a cable to a device the file doesn't have
            continue
        links[(a.device.name, a.name)] = b
        links[(b.device.name, b.name)] = a
    found: list[Found] = []
    found += _switching(net, ios, links)
    found += _hosts(net, ios, links)
    found += _routing(net, ios)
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
        except FileFormatError:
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
        except FileFormatError:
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
            for other, mine, theirs in nodes[here]:
                if {mine, theirs} == set(cut) or other in seen:
                    continue
                seen.add(other)
                todo.append(other)
        return seen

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
            allowed = ios[p.device.name].allowed(p.name)
            if allowed is None:
                continue
            missing = sorted(needed - allowed[0])
            for v in missing:
                where = sorted(set(on_left[v] + on_right[v]))
                found.append(
                    (
                        f"{p.device.name}.{p.name} (`{allowed[1]}`) leaves out VLAN {v}, which is used on "
                        f"both sides of its cable to {q.device.name}.{q.name}: {', '.join(where)}",
                        (p.device.name, q.device.name),
                    )
                )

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
        for ifname, (iface, _up) in me.addrs.items():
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
                gvlan = tag[0] if tag else svi
                if gvlan is not None and si.mode(sw.name) != "trunk" and si.access_vlan(sw.name) != gvlan:
                    found.append(
                        (
                            f"{d.name} is on {sw.device.name}.{sw.name} in VLAN {si.access_vlan(sw.name)}, "
                            f"but its gateway {gw} ({gws}) is in VLAN {gvlan}",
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
            if any(
                prefix.supernet_of(iface.network) if prefix.prefixlen <= iface.network.prefixlen else False
                for other, them in ios.items()
                if other != n
                for prefix, _ln in them.statics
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

    # static routes whose next hop isn't on any of the router's subnets
    for n, me in ios.items():
        nets = me.connected()
        for _prefix, line in me.statics:
            words = line.split()
            hop = _ip(words[4])
            if hop is None:
                continue  # an exit interface (maybe with a next hop on it)
            if not any(hop in subnet for subnet, _i in nets):
                found.append((f"{n}: `{line}`: next hop {hop} isn't in any of {n}'s subnets", (n,)))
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
