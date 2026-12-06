"""A small model of the network's control plane, for `audit()`: which hosts share a layer 2
segment, what DHCP would hand out, what each router's routing table holds, and where a ping
between two hosts stops.

Everything here is computed from the config in the file with IOS's rules (connected and
static routes, RIP, OSPF areas, EIGRP, redistribution, DHCP pools and relays, trunks and
DTP). It is a model, not Packet Tracer: where the file uses something the model doesn't know
(BGP, NAT, tunnels, VRFs, route maps, a home router or a cloud on the path) it says nothing
about that path rather than guess. A finding is reported once per cause, not once per pair
of hosts, and a failure that a plain config check already explains isn't reported again.
"""

from __future__ import annotations

import contextlib
import ipaddress
from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field

from ._errors import PktError
from ._model import Network, Port
from ._netlogic import (
    IGPS,
    NAMES,
    SWITCHES,
    Found,
    Ios,
    Packet,
    Proc,
    _acls,
    _applied,
    _classful,
    _group,
    _ip,
    _mac,
    _ospf_link,
    _routing_packet,
    _starts,
    _verdict,
)

Net = ipaddress.IPv4Network
Addr = ipaddress.IPv4Address
HOSTS = {"Pc", "Laptop", "Server", "Printer"}
_ESW = {"HWIC-4ESW", "NM-ESW-161", "NIM-ES2-4"}  # EtherSwitch cards: their ports are switch ports
OPAQUE_LINES = ("router bgp", "ip nat", "interface Tunnel", "vrf ", "ip vrf", "route-map", "crypto map")
AD = {"connected": 0, "static": 1, "eigrp": 90, "ospf": 110, "rip": 120, "eigrp-ext": 170}


class _Union:
    def __init__(self) -> None:
        self.up: dict[object, object] = {}

    def find(self, x: object) -> object:
        self.up.setdefault(x, x)
        while self.up[x] != x:
            self.up[x] = self.up[self.up[x]]
            x = self.up[x]
        return x

    def join(self, a: object, b: object) -> None:
        self.up[self.find(a)] = self.find(b)


@dataclass
class L3:
    """An addressed, up interface of a routing device (or a switch's management SVI)."""

    dev: str
    name: str
    iface: ipaddress.IPv4Interface
    seg: object = None


@dataclass
class Route:
    prefix: Net
    ad: int
    source: str  # 'connected', 'static', 'rip', 'ospf', 'eigrp'
    hop: Addr | None = None  # next hop address
    out: str | None = None  # exit interface
    via: str | None = None  # the neighbour it was learned from
    line: str = ""  # the static route's config line
    origin: str = ""  # the router the route comes from (dynamic routes)


@dataclass
class Host:
    name: str
    port: str
    ip: ipaddress.IPv4Interface | None
    gateway: Addr | None
    dhcp: bool
    seg: object = None
    lease: str = ""  # 'R1 pool STAFF' when DHCP gave it


@dataclass
class Model:
    net: Network
    ios: dict[str, Ios]
    routers: set[str] = field(default_factory=set)  # devices that route
    opaque: set[str] = field(default_factory=set)  # devices the model doesn't follow
    l3: list[L3] = field(default_factory=list)
    hosts: dict[str, Host] = field(default_factory=dict)
    seg_devices: dict[object, set[str]] = field(default_factory=lambda: defaultdict(set))
    tables: dict[str, list[Route]] = field(default_factory=dict)
    findings: list[Found] = field(default_factory=list)
    virtual: set[Addr] = field(default_factory=set)  # HSRP and friends
    port_seg: dict[tuple[str, str], object] = field(default_factory=dict)  # router port -> its segment


# ---------------------------------------------------------------- layer 2


def _down(m: Model, p: Port) -> bool:
    """The port can't pass traffic, by its own config (shut) or its cable's far end."""
    return bool(p.device.has_ios and not p.up)


def _reported_shut(p: Port, other: Port) -> bool:
    """A shut port the plain audit reports (so the hopeful run may treat it as up): any router
    port, and a switch port facing a host. A shut port between two switches may be meant."""
    if not p.device.has_ios or p.up:
        return True
    return p.device.kind == "Router" or not other.device.has_ios


def _effective_vlans(m: Model, name: str) -> set[int]:
    d = m.net.device(name)
    vtp = d.vtp
    if vtp is not None and vtp.mode == "client" and vtp.domain:
        for other in m.ios.values():
            ov = other.dev.vtp
            if other.dev.kind in SWITCHES and ov is not None and ov.mode == "server" and ov.domain == vtp.domain:
                return set(other.dev.vlans) | set(d.vlans)
    return set(d.vlans)


def _trunking(m: Model, a: Port, b: Port) -> tuple[bool, bool]:
    """Whether each end of a switch-to-switch cable runs as a trunk, by DTP: `trunk` always,
    `dynamic desirable` when the far end answers DTP, `dynamic auto` when the far end asks.
    A port with `nonegotiate` sends no DTP. Not set is `dynamic auto`, as on a 2960."""
    ia, ib = m.ios[a.device.name], m.ios[b.device.name]
    ma, mb = ia.mode(a.name) or "dynamic auto", ib.mode(b.name) or "dynamic auto"
    na, nb = ia.says(a.name, "switchport", "nonegotiate"), ib.says(b.name, "switchport", "nonegotiate")

    def runs(mine: str, theirs: str, *, quiet: bool) -> bool:
        if mine in ("trunk", "access"):
            return mine == "trunk"
        if mine == "dynamic desirable":
            return theirs != "access" and not quiet
        return theirs in ("trunk", "dynamic desirable") and not quiet

    return runs(ma, mb, quiet=nb), runs(mb, ma, quiet=na)


def _layer2(m: Model, *, hopeful: bool = False) -> None:
    u = _Union()
    net, ios = m.net, m.ios
    switch = {n for n, me in ios.items() if me.dev.kind in SWITCHES}
    vlans = {n: _effective_vlans(m, n) for n in switch}

    def sw_untagged(s: Port) -> object | None:
        me = ios[s.device.name]
        mode = me.mode(s.name)
        if mode == "trunk":
            v = me.native(s.name)
        else:
            v = me.access_vlan(s.name)
        return ("bd", s.device.name, v) if v in vlans[s.device.name] else None

    def router_ends(r: Port) -> tuple[object | None, dict[int, object]]:
        """(untagged node, {tag: node}) of a router port."""
        me = ios[r.device.name]
        untagged: object | None = ("if", r.device.name, r.name)
        tagged: dict[int, object] = {}
        for tag, sub in me.tags(r.name).items():
            q = me.dot1q(sub)
            if q and q[1]:
                untagged = ("if", r.device.name, sub)
            else:
                tagged[tag] = ("if", r.device.name, sub)
        return untagged, tagged

    esw = {  # routers with switch ports (an EtherSwitch module): the model doesn't follow them
        n
        for n, me in ios.items()
        if me.dev.kind == "Router"
        and any(any(_starts(ln, "switchport") is not None for ln in b) for b in me.bodies.values())
    }
    m.opaque |= esw
    marks: list[tuple[object, str]] = []
    for link in net.links:
        try:
            a, b = link.ports
        except PktError:
            continue
        if (_down(m, a) or _down(m, b)) and not (hopeful and _reported_shut(a, b) and _reported_shut(b, a)):
            continue
        da, db = a.device, b.device
        for d in (da, db):
            if not d.has_ios and d.kind not in HOSTS and d.kind not in ("Hub", "Repeater"):
                m.opaque.add(d.name)
        kinds = []
        for p in (a, b):
            d = p.device
            if d.name in switch and not ios[d.name].routed(p.name):
                kinds.append("sw")
            elif d.has_ios:
                kinds.append("rt")
            elif d.kind in ("Hub", "Repeater"):
                kinds.append("hub")
            else:
                kinds.append("host")
        if link.cable == "serial" and kinds == ["rt", "rt"]:
            enc = [
                next(
                    (r[0].lower() for ln in ios[p.device.name].body(p.name) if (r := _starts(ln, "encapsulation"))),
                    "hdlc",
                )
                for p in (a, b)
            ]
            if enc[0] != enc[1] and not hopeful:
                continue

        def node(p: Port, kind: str) -> object | None:
            if kind == "hub":
                return ("hub", p.device.name)
            if kind == "host":
                return ("host", p.device.name, p.name)
            if kind == "rt":
                return router_ends(p)[0]
            return sw_untagged(p)

        if kinds == ["sw", "sw"]:
            ta, tb = _trunking(m, a, b)
            ia, ib = ios[da.name], ios[db.name]
            if ta and tb:
                aa, ab = ia.allowed(a.name), ib.allowed(b.name)
                both = (aa[0] if aa else frozenset(range(1, 4095))) & (ab[0] if ab else frozenset(range(1, 4095)))
                na, nb = ia.native(a.name), ib.native(b.name)
                if na in both and nb in both and na in vlans[da.name] and nb in vlans[db.name]:
                    u.join(("bd", da.name, na), ("bd", db.name, nb))
                for v in both & vlans[da.name] & vlans[db.name]:
                    if v not in (na, nb):
                        u.join(("bd", da.name, v), ("bd", db.name, v))
            else:
                va = ia.native(a.name) if ta else ia.access_vlan(a.name)
                vb = ib.native(b.name) if tb else ib.access_vlan(b.name)
                if va in vlans[da.name] and vb in vlans[db.name]:
                    u.join(("bd", da.name, va), ("bd", db.name, vb))
            continue
        if "sw" in kinds and "rt" in kinds:
            sp, rp = (a, b) if kinds[0] == "sw" else (b, a)
            me = ios[sp.device.name]
            untagged, tagged = router_ends(rp)
            mode = me.mode(sp.name)
            if mode == "trunk":
                allowed = me.allowed(sp.name)
                native = me.native(sp.name)
                if untagged is not None and native in vlans[sp.device.name]:
                    u.join(untagged, ("bd", sp.device.name, native))
                for tag, nd in tagged.items():
                    ok = allowed is None or tag in allowed[0]
                    if ok and tag != native and tag in vlans[sp.device.name]:
                        u.join(nd, ("bd", sp.device.name, tag))
            else:
                v = me.access_vlan(sp.name)
                if untagged is not None and v in vlans[sp.device.name]:
                    u.join(untagged, ("bd", sp.device.name, v))
            continue
        na_, nb_ = node(a, kinds[0]), node(b, kinds[1])
        for p, nd in ((a, na_), (b, nb_)):
            other = b if p is a else a
            if other.device.name in m.opaque and nd is not None:
                marks.append((nd, other.device.name))
        if na_ is not None and nb_ is not None:
            u.join(na_, nb_)
        if kinds == ["rt", "rt"]:  # sub-interfaces with the same tag at both ends
            ta_, tb_ = router_ends(a)[1], router_ends(b)[1]
            for t in set(ta_) & set(tb_):
                u.join(ta_[t], tb_[t])

    # SVIs join their VLAN on that switch
    for n in switch:
        me = ios[n]
        for name in me.addrs:
            if name.startswith("Vlan") and name[4:].isdigit() and int(name[4:]) in vlans[n]:
                u.join(("if", n, name), ("bd", n, int(name[4:])))

    for n, me in ios.items():
        is_router = me.dev.kind == "Router" or (
            me.dev.kind == "MultiLayerSwitch" and any(ln.strip() == "ip routing" for ln in me.dev.running_config)
        )
        if is_router:
            m.routers.add(n)
        if any(ln.startswith(OPAQUE_LINES) for ln in me.dev.running_config):
            m.opaque.add(n)

        for name, (iface, up) in me.addrs.items():
            if not up and not hopeful:
                continue
            if name in me.dev.ports and net.link_at(me.dev, name) is None:
                continue
            parent = name.split(".")[0]
            if "." in name and (parent not in me.dev.ports or not (me.dev.ports[parent].up or hopeful)):
                continue
            seg = u.find(("if", n, name))
            m.l3.append(L3(n, name, iface, seg))
            m.seg_devices[seg].add(n)
            for ln in me.body(name):  # HSRP, VRRP, GLBP: the shared gateway address
                w = ln.split()
                if w[:2] == ["ip", "address"] and w[-1:] == ["secondary"] and len(w) == 5:
                    with contextlib.suppress(ValueError):
                        m.l3.append(L3(n, name, ipaddress.IPv4Interface(f"{w[2]}/{w[3]}"), seg))
                    continue
                if w[:1] in (["standby"], ["vrrp"], ["glbp"]) and len(w) >= 3 and w[-2] == "ip" and (vip := _ip(w[-1])):
                    m.l3.append(L3(n, name, ipaddress.IPv4Interface(f"{vip}/{iface.network.prefixlen}"), seg))
                    m.virtual.add(vip)
    for node_, x in list(u.up.items()):
        if isinstance(node_, tuple) and node_[0] in ("bd", "hub", "host"):
            m.seg_devices[u.find(x)].add(str(node_[1]))
    for nd, who in marks:
        m.seg_devices[u.find(nd)].add(who)
    for n, me in ios.items():  # every router port's segment, addressed or not
        if me.dev.kind == "Router" or n in m.routers:
            for p in me.dev:
                if p.link is not None:
                    m.port_seg[(n, p.name)] = u.find(("if", n, p.name))
    for d in net.devices:
        if d.has_ios or d.kind not in HOSTS:
            continue
        port = next((p for p in d if p.link is not None), None)
        if port is None:
            continue
        seg = u.find(("host", d.name, port.name))
        hiface = None
        if port.address:
            try:
                hiface = ipaddress.IPv4Interface(port.address)
            except ValueError:
                continue
        m.hosts[d.name] = Host(d.name, port.name, hiface, _ip(d.gateway or ""), d.dhcp, seg)
    # devices that sit on a segment with something the model doesn't follow
    for seg, devs in m.seg_devices.items():
        if devs & m.opaque:
            for h in m.hosts.values():
                if h.seg == seg:
                    m.opaque.add(h.name)


# ---------------------------------------------------------------- DHCP


@dataclass
class Pool:
    dev: str
    name: str
    network: Net | None
    router: Addr | None


def _pools(me: Ios) -> list[Pool]:
    from ._iosconfig import blocks

    out = []
    for header, body in blocks(me.dev.running_config):
        words = header.split()
        if words[:3] == ["ip", "dhcp", "pool"] and len(words) == 4:
            network = router = None
            for ln in body:
                w = ln.split()
                if w[:1] == ["network"] and len(w) >= 3:
                    with contextlib.suppress(ValueError):
                        network = ipaddress.IPv4Network(f"{w[1]}/{w[2]}", strict=False)
                elif w[:1] == ["default-router"] and len(w) >= 2:
                    router = _ip(w[1])
            out.append(Pool(me.dev.name, words[3], network, router))
    return out


def _excluded(me: Ios) -> list[tuple[Addr, Addr]]:
    out = []
    for ln in me.dev.running_config:
        w = ln.split()
        if w[:3] == ["ip", "dhcp", "excluded-address"] and len(w) >= 4:
            lo, hi = _ip(w[3]), _ip(w[4] if len(w) > 4 else w[3])
            if lo and hi:
                out.append((lo, hi))
    return out


def _dhcp(m: Model) -> None:
    pools = {n: _pools(me) for n, me in m.ios.items()}
    excluded = {n: _excluded(me) for n, me in m.ios.items()}
    owner = {i.iface.ip: i for i in m.l3}
    used: set[Addr] = {h.ip.ip for h in m.hosts.values() if h.ip}
    statics = {h.ip.ip: h for h in m.hosts.values() if h.ip and not h.dhcp}
    explained_pools: set[tuple[str, str]] = set()

    def leasable(dev: str, pool: Pool) -> list[Addr]:
        assert pool.network is not None
        out = []
        for a in pool.network.hosts():
            if any(lo <= a <= hi for lo, hi in excluded[dev]):
                continue
            if a == pool.router or a in owner:
                continue
            out.append(a)
        return out

    def serving(i: L3) -> tuple[str, Pool | None, str]:
        """(server device, pool, why not) for DHCP clients behind interface i."""
        me = m.ios[i.dev]
        mine = [p for p in pools[i.dev] if p.network is not None and i.iface.ip in p.network]
        if mine:
            return i.dev, mine[0], ""
        helpers = [h for ln in me.body(i.name) if (r := _starts(ln, "ip", "helper-address")) and (h := _ip(r[0]))]
        for h in helpers:
            srv = owner.get(h)
            if srv is None:
                return "", None, f"its `ip helper-address {h}` is no device's address"
            theirs = [p for p in pools[srv.dev] if p.network is not None and i.iface.ip in p.network]
            if theirs:
                return srv.dev, theirs[0], ""
            return srv.dev, None, f"its `ip helper-address {h}` points at {srv.dev}, which has no pool for it"
        return "", None, ""

    def orphan(dev: str, p: Pool) -> bool:
        """No interface of its router is in the pool's network, and no relay points at it."""
        assert p.network is not None
        net_ = p.network
        local = any(i.dev == dev and i.iface.ip in net_ for i in m.l3)
        relayed = any(  # relayed here, or relayed elsewhere by mistake (reported on that interface)
            _starts(ln, "ip", "helper-address") is not None and i.iface.ip in net_
            for i in m.l3
            for ln in m.ios[i.dev].body(i.name)
        )
        return not local and not relayed

    # pool sanity, independent of clients
    for dev, ps in pools.items():
        for p in ps:
            if p.network is None or orphan(dev, p):
                continue
            gw_if = [i for i in m.l3 if i.iface.network == p.network or (p.network.overlaps(i.iface.network))]
            if p.router is not None and p.router not in p.network:
                m.findings.append(
                    (
                        f"{dev}: DHCP pool {p.name} ({p.network}) has `default-router {p.router}`, outside the pool's "
                        "network",
                        (dev,),
                    )
                )
                explained_pools.add((dev, p.name))
            elif p.router is not None and p.router not in owner and gw_if:
                m.findings.append(
                    (
                        f"{dev}: DHCP pool {p.name} has `default-router {p.router}`, which no device has "
                        f"({', '.join(sorted({f'{i.dev}.{i.name} is {i.iface.ip}' for i in gw_if}))})",
                        (dev,),
                    )
                )
                explained_pools.add((dev, p.name))
            if not leasable(dev, p):
                m.findings.append(
                    (
                        f"{dev}: `ip dhcp excluded-address` covers every address of DHCP pool {p.name} ({p.network}), "
                        "so it has nothing to lease",
                        (dev,),
                    )
                )
                explained_pools.add((dev, p.name))
            for a, h in sorted(statics.items()):
                if a in p.network and a in leasable(dev, p) and h.name not in m.opaque:
                    m.findings.append(
                        (
                            f"{h.name} has the static address {a}, which {dev}'s DHCP pool {p.name} can lease "
                            "(it isn't excluded)",
                            (h.name, dev),
                        )
                    )

    # clients: lease or say why not
    told: set[tuple[str, str]] = set()
    clients = sorted((h for h in m.hosts.values() if h.dhcp), key=lambda h: h.name)
    for h in clients:
        if h.name in m.opaque:
            continue
        here = [i for i in m.l3 if i.seg == h.seg]
        if not here:
            continue  # nothing routed on its segment: the layer 2 checks say why
        got = None
        reasons = []
        for i in here:
            srv, pool, why = serving(i)
            if pool is not None and pool.network is not None:
                got = (srv, pool)
                break
            reasons.append((i, why))
        if got is None:
            i, why = reasons[0]
            key = (i.dev, i.name)
            names = sorted(x.name for x in clients if x.seg == h.seg)
            others = [
                p
                for p in pools[i.dev]
                if p.network is not None
                and not any(j.iface.network.overlaps(p.network) for j in m.l3 if j.dev == i.dev)
            ]
            extra = "".join(
                f"; its pool {p.name} is for {p.network}, which none of its interfaces is in" for p in others
            )
            for p in others:
                explained_pools.add((i.dev, p.name))
            if key not in told:
                told.add(key)
                sw = _access_port(m, h) if len(names) == 1 else ""
                m.findings.append(
                    (
                        f"{i.dev}.{i.name} ({i.iface.network}) has DHCP clients ({', '.join(names)}{sw}) but no DHCP "
                        f"pool for that subnet and no `ip helper-address`{(': ' + why) if why else ''}{extra}",
                        (i.dev, *names),
                    )
                )
            continue
        srv, pool = got
        assert pool.network is not None
        free = [a for a in leasable(srv, pool) if a not in used]
        if not free:
            continue
        a = free[0]
        used.add(a)
        h.ip = ipaddress.IPv4Interface(f"{a}/{pool.network.prefixlen}")
        h.gateway = pool.router
        h.lease = f"{srv} pool {pool.name}"
    # pools whose network no interface serves
    for dev, ps in pools.items():
        for p in ps:
            if p.network is None or (dev, p.name) in explained_pools:
                continue
            if orphan(dev, p):
                m.findings.append(
                    (
                        f"{dev}: DHCP pool {p.name} is for {p.network}, which none of {dev}'s interfaces is in and no "
                        "`ip helper-address` relays to",
                        (dev,),
                    )
                )


def _access_port(m: Model, h: Host) -> str:
    link = m.net.link_at(h.name, h.port)
    if link is None:
        return ""
    far = link.other(m.net.device(h.name)[h.port])
    me = m.ios.get(far.device.name)
    if me is None or far.device.kind not in SWITCHES or me.mode(far.name) == "trunk":
        return ""
    return f" on {far.device.name}.{far.name} in VLAN {me.access_vlan(far.name)}"


# ---------------------------------------------------------------- routing


def _neighbours(m: Model, kind: str, *, hopeful: bool, loose: bool = False) -> list[tuple[L3, L3, Proc, Proc, str]]:
    """Adjacencies for one protocol: (mine, theirs, my process, their process, area). RIP's are
    one way (theirs sends, mine listens). `hopeful` drops every condition but being on the
    same segment with both ends running the protocol, for telling which failures the plain
    checks already explain."""
    out = []
    by_seg: dict[object, list[L3]] = defaultdict(list)
    for i in m.l3:
        if i.dev in m.routers:
            by_seg[i.seg].append(i)
    for ends in by_seg.values():
        for x in ends:
            for y in ends:
                if x.dev == y.dev or x.iface.network != y.iface.network:
                    continue
                mx, my = m.ios[x.dev], m.ios[y.dev]
                for px in mx.runs(kind):
                    for py in my.runs(kind):
                        cx, cy = mx.covers(px, x.name, x.iface), my.covers(py, y.name, y.iface)
                        if hopeful:
                            if kind == "eigrp" and px.ident != py.ident:
                                continue
                            out.append((x, y, px, py, cx if cx is not None else (cy or "")))
                            continue
                        if cx is None or cy is None:
                            continue
                        if loose:  # both ends cover the link; the conditions are checked elsewhere
                            out.append((x, y, px, py, cx))
                            continue
                        if kind == "rip":
                            if my.passive(py, y.name):
                                continue  # y doesn't send
                            vy = my.rip_version(py)
                            if vy != mx.rip_version(px) and not any(
                                _starts(ln, "ip", "rip") is not None for ln in mx.body(x.name) + my.body(y.name)
                            ):
                                continue
                        else:
                            if mx.passive(px, x.name) or my.passive(py, y.name):
                                continue
                            if kind == "eigrp" and (px.ident != py.ident or _k(px) != _k(py)):
                                continue
                            if kind == "ospf":
                                if cx != cy or _stub(px, cx) != _stub(py, cy):
                                    continue
                                lx, ly = _ospf_link(mx, px, x.name, cx), _ospf_link(my, py, y.name, cy)
                                if lx[:3] != ly[:3]:
                                    continue
                                if lx[2] == "message-digest" and not any(
                                    lx[3].get(k) == v for k, v in ly[3].items() if k != "plain"
                                ):
                                    continue
                                if lx[2] == "plain" and lx[3].get("plain") != ly[3].get("plain"):
                                    continue
                                if _rid(mx, px) and _rid(mx, px) == _rid(my, py):
                                    continue
                        acl = _applied(mx, x.name, "in")
                        entries = _acls(mx.dev).get(acl or "") if acl else None
                        if acl and entries is not None:
                            pkt = _routing_packet(kind, my.rip_version(py) if kind == "rip" else 0, y.iface.ip)
                            if not _verdict(entries, pkt):
                                continue
                        out.append((x, y, px, py, cx or ""))
    return out


def _k(p: Proc) -> str:
    return next((" ".join(ln.split()[2:]) for ln in p.body if ln.startswith("metric weights")), "0 1 0 1 0 0")


def _stub(p: Proc, area: str) -> str:
    from ._netlogic import _area

    for ln in p.body:
        w = ln.split()
        if len(w) >= 3 and w[0] == "area" and _area(w[1]) == area and w[2] in ("stub", "nssa"):
            return w[2]
    return ""


def _rid(me: Ios, p: Proc) -> str:
    return next((ln.split()[1] for ln in p.body if ln.startswith("router-id ")), "")


def _connected(m: Model, n: str) -> list[Route]:
    return [Route(i.iface.network, 0, "connected", out=i.name) for i in m.l3 if i.dev == n]


def _statics(m: Model, n: str, have: list[Route]) -> list[Route]:
    out = []
    me = m.ios[n]
    up = {i.name for i in m.l3 if i.dev == n}
    for prefix, line in me.statics:
        w = line.split()[4:]
        hop = _ip(w[0]) if w else None
        out_if = None
        rest = w[1:]
        if hop is None and w:
            from ._netlogic import _canon

            out_if = _canon(w[0])
            if out_if not in up:
                continue
            hop = _ip(w[1]) if len(w) > 1 else None
            rest = w[2:] if hop else w[1:]
        ad = int(rest[0]) if rest and rest[0].isdigit() else 1
        if hop is not None and out_if is None and not any(r.prefix.prefixlen < 32 and hop in r.prefix for r in have):
            continue  # next hop not reachable yet
        out.append(Route(prefix, ad, "static", hop=hop, out=out_if, line=line))
    return out


def _routing(m: Model, *, hopeful: bool) -> dict[str, list[Route]]:
    routers = sorted(m.routers)  # NAT and the like change forwarding, not what's learned
    tables: dict[str, list[Route]] = {}
    adj = {k: _neighbours(m, k, hopeful=hopeful) for k in IGPS}
    injected: dict[tuple[str, str, str], dict[Net, int]] = defaultdict(dict)  # (router, kind, ident) -> {prefix: seed}
    for _round in range(6):
        for n in routers:
            base = _connected(m, n)
            tables[n] = base + _statics(m, n, base)
        learned = _learn(m, routers, adj, injected, tables, hopeful=hopeful)
        for n in routers:
            best: dict[Net, Route] = {}
            for r in tables[n] + learned.get(n, []):
                if r.prefix not in best or r.ad < best[r.prefix].ad:
                    best[r.prefix] = r
            tables[n] = list(best.values())
        new = _redistribute(m, routers, tables, hopeful=hopeful)
        if new == injected:
            break
        injected = new
    return tables


def _covered(m: Model, n: str, p: Proc, *, hopeful: bool) -> list[tuple[L3, str]]:
    me = m.ios[n]
    out = []
    for i in m.l3:
        if i.dev != n:
            continue
        c = me.covers(p, i.name, i.iface)
        if c is None and hopeful:
            known = [x for j in m.l3 if j.dev == n and (x := me.covers(p, j.name, j.iface)) is not None]
            c = known[0] if known else ""
        if c is not None:
            out.append((i, c))
    return out


def _learn(
    m: Model,
    routers: list[str],
    adj: dict[str, list[tuple[L3, L3, Proc, Proc, str]]],
    injected: dict[tuple[str, str, str], dict[Net, int]],
    tables: dict[str, list[Route]],
    *,
    hopeful: bool,
) -> dict[str, list[Route]]:
    out: dict[str, list[Route]] = defaultdict(list)
    rset = set(routers)
    for kind in IGPS:
        # who originates what
        origin: dict[str, dict[Net, tuple[int, bool]]] = defaultdict(dict)  # router -> prefix -> (seed, external)
        areas: dict[str, dict[str, set[Net]]] = defaultdict(lambda: defaultdict(set))  # ospf: router -> area -> nets
        for n in routers:
            for p in m.ios[n].runs(kind):
                for i, area in _covered(m, n, p, hopeful=hopeful):
                    origin[n][i.iface.network] = (0, False)
                    areas[n][area].add(i.iface.network)
                for (rn, k, _ident), inj in injected.items():
                    if rn == n and k == kind:
                        for pre, seed in inj.items():
                            origin[n].setdefault(pre, (seed, True))
        edges = [(x, y, a) for x, y, _px, _py, a in adj[kind] if x.dev in rset and y.dev in rset]
        if kind == "ospf":
            for n, routes in _ospf(m, routers, edges, origin, areas).items():
                out[n] += routes
            continue
        # RIP and EIGRP: everyone joined to the origin learns it; RIP stops at 16 hops
        listen: dict[str, list[tuple[str, L3, L3]]] = defaultdict(list)
        for x, y, _a in edges:
            listen[y.dev].append((x.dev, x, y))  # y sends to x
        for src, prefixes in origin.items():
            for pre, (seed, ext) in prefixes.items():
                dist = {src: 0}
                start = seed if kind == "rip" and ext else 1
                todo = deque([src])
                via: dict[str, tuple[str, L3]] = {}
                while todo:
                    here = todo.popleft()
                    for there, x, _y in listen[here]:
                        if there in dist:
                            continue
                        metric = start + dist[here]
                        if kind == "rip" and metric >= 16:
                            continue
                        dist[there] = dist[here] + 1
                        via[there] = (here, x)
                        todo.append(there)
                for there, (here, x) in via.items():
                    hop_if = next((i for i in m.l3 if i.dev == here and i.seg == x.seg), None)
                    ad = AD["eigrp-ext"] if kind == "eigrp" and ext else AD[kind]
                    out[there].append(
                        Route(pre, ad, kind, hop=hop_if.iface.ip if hop_if else None, out=x.name, via=here, origin=src)
                    )
    # keep the best per prefix per router for each protocol (closest origin)
    return out


def _ospf(
    m: Model,
    routers: list[str],
    edges: list[tuple[L3, L3, str]],
    origin: dict[str, dict[Net, tuple[int, bool]]],
    areas: dict[str, dict[str, set[Net]]],
) -> dict[str, list[Route]]:
    """OSPF with areas: intra-area routes inside an area's joined routers, inter-area routes
    through ABRs (which take them only from area 0), externals everywhere but stub areas."""
    comp: dict[tuple[str, str], int] = {}  # (router, area) -> component id
    u = _Union()
    for n, ar in areas.items():
        for a in ar:
            u.find((n, a))
    for x, y, a in edges:
        u.join((x.dev, a), (y.dev, a))
    ids: dict[object, int] = {}
    for key in list(u.up):
        if isinstance(key, tuple):
            comp[(str(key[0]), str(key[1]))] = ids.setdefault(u.find(key), len(ids))
    intra: dict[int, set[Net]] = defaultdict(set)
    members: dict[int, set[str]] = defaultdict(set)
    area_of: dict[int, str] = {}
    for (n, a), c in comp.items():
        intra[c] |= areas[n][a]
        members[c].add(n)
        area_of[c] = a
    abr = {n for n, ar in areas.items() if "0" in ar and len(ar) > 1}
    stub = {
        c
        for c, a in area_of.items()
        if a != "0" and any(_stub(p, a) for n in members[c] for p in m.ios[n].runs("ospf"))
    }
    # what each component hears as inter-area routes
    backbone_inter: dict[int, set[Net]] = defaultdict(set)
    for n in abr:
        b = comp[(n, "0")]
        for a in areas[n]:
            if a != "0":
                backbone_inter[b] |= intra[comp[(n, a)]]
    inter: dict[int, set[Net]] = defaultdict(set)
    for n in abr:
        b = comp[(n, "0")]
        for a in areas[n]:
            if a == "0":
                continue
            c = comp[(n, a)]
            inter[c] |= intra[b] | backbone_inter[b]
            for a2 in areas[n]:
                if a2 not in ("0", a):
                    inter[c] |= intra[comp[(n, a2)]]
    inter.update({b: inter[b] | s for b, s in backbone_inter.items()})
    # what each router knows, and which components it hears from (for externals)
    knows: dict[str, set[Net]] = defaultdict(set)
    hears: dict[str, set[int]] = defaultdict(set)
    for n, ar in areas.items():
        mine = [comp[(n, a)] for a in ar]
        for c in mine:
            knows[n] |= intra[c]
            hears[n].add(c)
        if n in abr:
            b = comp[(n, "0")]
            knows[n] |= inter[b]
            hears[n] |= {comp[(x, a)] for x in abr if comp.get((x, "0")) == b for a in areas[x]}
        else:
            for c in mine:
                knows[n] |= inter[c]
                for xr in abr:
                    if comp.get((xr, area_of[c])) == c:
                        hears[n] |= {comp[(xr, a)] for a in areas[xr]}
                        b = comp[(xr, "0")]
                        hears[n] |= {comp[(yy, a)] for yy in abr if comp.get((yy, "0")) == b for a in areas[yy]}
    externals: dict[Net, set[str]] = defaultdict(set)
    for n, prefixes in origin.items():
        for pre, (_seed, ext) in prefixes.items():
            if ext:
                externals[pre].add(n)
    stub_default = Net("0.0.0.0/0")
    stubby: set[str] = set()  # routers only in stub areas: the ABR gives them a default
    for n in areas:
        only_stub = all(comp[(n, a)] in stub for a in areas[n])
        for pre, asbrs in externals.items():
            if only_stub:
                continue
            if any(comp.get((x, a)) in hears[n] for x in asbrs for a in areas.get(x, {})):
                knows[n].add(pre)
        if only_stub and any(x in abr for c in (comp[(n, a)] for a in areas[n]) for x in members[c]):
            stubby.add(n)
    # next hops: from the routers that have each prefix themselves, outwards through routers that know it
    graph: dict[str, list[tuple[str, L3, L3]]] = defaultdict(list)
    for x, y, _a in edges:
        graph[y.dev].append((x.dev, x, y))
    out: dict[str, list[Route]] = defaultdict(list)
    every = set().union(*knows.values()) if knows else set()
    jobs: list[tuple[Net, set[str] | None]] = [(pre, None) for pre in every]
    if stubby:
        jobs.append((stub_default, stubby))
    for pre, only in jobs:
        if only is not None:
            starts = set(abr)
        else:
            starts = {n for n, ar in areas.items() if any(pre in s for s in ar.values())} | externals.get(pre, set())
        seen = set(starts)
        todo = deque(starts)
        while todo:
            here = todo.popleft()
            for there, x, y in graph[here]:
                if there in seen or (pre not in knows[there] if only is None else there not in only):
                    continue
                seen.add(there)
                todo.append(there)
                ext = pre in externals and not any(pre in s for s in areas[there].values())
                out[there].append(
                    Route(pre, AD["ospf"], "ospf", hop=y.iface.ip, out=x.name, via=here, origin="ext" if ext else "")
                )
    return out


def _runs_on(m: Model, n: str, kind: str, ifname: str) -> bool:
    me = m.ios[n]
    i = next((i for i in m.l3 if i.dev == n and i.name == ifname), None)
    return i is not None and any(me.covers(q, ifname, i.iface) is not None for q in me.runs(kind))


def _redistribute(
    m: Model, routers: list[str], tables: dict[str, list[Route]], *, hopeful: bool
) -> dict[tuple[str, str, str], dict[Net, int]]:
    out: dict[tuple[str, str, str], dict[Net, int]] = defaultdict(dict)
    for n in routers:
        me = m.ios[n]
        for p in me.procs:
            if p.kind not in IGPS:
                continue
            default_metric = next(
                (
                    int(w[1])
                    for ln in p.body
                    if (w := ln.split())[:1] == ["default-metric"] and len(w) == 2 and w[1].isdigit()
                ),
                None,
            )
            for ln in p.body:
                w = ln.split()
                if w[:1] == ["default-information"] and "originate" in w:
                    has = any(r.prefix.prefixlen == 0 and r.source != p.kind for r in tables[n])
                    if has or "always" in w:
                        out[(n, p.kind, p.ident)][Net("0.0.0.0/0")] = 1
                if w[:1] != ["redistribute"] or len(w) < 2:
                    continue
                src = w[1]
                ident = w[2] if len(w) > 2 and w[2].isdigit() else ""
                metric = (
                    int(w[w.index("metric") + 1])
                    if "metric" in w[:-1] and w[w.index("metric") + 1].isdigit()
                    else default_metric
                )
                if p.kind in ("rip", "eigrp") and src not in ("connected", "static") and metric is None and not hopeful:
                    continue
                if src in IGPS and ident and not any(q.kind == src and q.ident == ident for q in me.procs):
                    if not hopeful:
                        continue
                    ident = ""
                seed = metric if (p.kind == "rip" and metric is not None and not hopeful) else 1
                for r in tables[n]:
                    ok = r.source == src or (
                        src in IGPS and r.source == "connected" and _runs_on(m, n, src, r.out or "")
                    )
                    if not ok or (r.prefix.prefixlen == 0 and p.kind == "ospf"):
                        continue  # OSPF takes a default only with default-information originate
                    if p.kind == "ospf" and "subnets" not in w and r.prefix != _classful(r.prefix.network_address):
                        continue
                    out[(n, p.kind, p.ident)][r.prefix] = seed
    return dict(out)


# ---------------------------------------------------------------- tracing pings


def _lookup(table: list[Route], dst: Addr) -> Route | None:
    best = None
    for r in table:
        if dst in r.prefix and (best is None or r.prefix.prefixlen > best.prefix.prefixlen):
            best = r
    return best


@dataclass
class Stop:
    kind: str  # 'gateway', 'route', 'loop', 'deliver', 'hop'
    at: str
    detail: str
    devices: tuple[str, ...]
    key: tuple[object, ...]


def _trace(m: Model, tables: dict[str, list[Route]], s: Host, d: Host) -> Stop | None:
    """None if a packet from s gets to d by the model, else where it stops; raises Skip for
    paths the model doesn't follow (or an ACL drops on purpose)."""
    assert s.ip is not None and d.ip is not None
    dst = d.ip.ip
    if dst in s.ip.network:
        if s.seg == d.seg:
            return None
        return Stop(
            "deliver",
            s.name,
            f"{s.name} and {d.name} share {s.ip.network} but not a layer 2 segment",
            (s.name, d.name),
            ("l2", s.name, d.name),
        )
    gw = s.gateway
    gl3 = next((i for i in m.l3 if i.seg == s.seg and i.iface.ip == gw), None)
    if gl3 is None:
        return Stop(
            "gateway", s.name, f"{s.name} can't reach its gateway {gw}{_why_cut(m, s)}", (s.name,), ("gw", s.name)
        )
    here, came = gl3.dev, gl3
    seen = []
    for _ in range(32):
        if here in m.opaque or here not in m.routers:
            raise Skip
        if not _acl_ok(m, came, "in", s, d):
            raise Skip
        seen.append(here)
        conn = next((i for i in m.l3 if i.dev == here and dst in i.iface.network), None)
        if conn is not None:
            if not _acl_ok(m, conn, "out", s, d):
                raise Skip
            if conn.seg == d.seg:
                return None
            return Stop(
                "deliver",
                here,
                f"{here}.{conn.name} ({conn.iface.network}) doesn't reach {{who}} at layer 2",
                (here,),
                ("l2", here, conn.name),
            )
        r = _lookup(tables.get(here, []), dst)
        if r is None:
            return Stop("route", here, "", (here,), ("route", here))
        out_if = next((i for i in m.l3 if i.dev == here and i.name == r.out), None)
        if out_if is None and r.hop is not None:
            out_if = next((i for i in m.l3 if i.dev == here and r.hop in i.iface.network), None)
        if out_if is None:
            return Stop("route", here, "", (here,), ("route", here))
        if not _acl_ok(m, out_if, "out", s, d):
            raise Skip
        target = r.hop
        nxt = None
        if target is not None:
            nxt = next((i for i in m.l3 if i.seg == out_if.seg and i.iface.ip == target and i.dev != here), None)
            if nxt is None and any(h.ip and h.ip.ip == target and h.seg == out_if.seg for h in m.hosts.values()):
                return Stop("hop", here, f"next hop {target} is a host", (here,), ("hop", here, r.line or r.source))
        else:  # exit interface only: ARP for the destination itself, so a router must proxy for it
            for i in m.l3:
                if i.seg != out_if.seg or i.dev == here or i.dev not in m.routers:
                    continue
                rr = _lookup(tables.get(i.dev, []), dst)
                if rr is not None and rr.out != i.name:
                    nxt = i
                    break
        if nxt is None:
            why = (
                f"no device on {here}.{out_if.name}'s segment has {target}"
                if target is not None
                else f"nothing on {here}.{out_if.name}'s segment ({out_if.iface.network}) is in {r.prefix} or "
                "routes it elsewhere"
            )
            return Stop("hop", here, why, (here,), ("hop", here, r.line or f"{r.source} {r.prefix}"))
        if nxt.dev in seen:
            loop = seen[seen.index(nxt.dev) :] + [nxt.dev]
            return Stop("loop", here, " -> ".join(loop), tuple(dict.fromkeys(loop)), ("loop", tuple(sorted(set(loop)))))
        here, came = nxt.dev, nxt
    raise Skip


def _why_cut(m: Model, h: Host) -> str:
    """Shut links between switches, and trunks that leave out the host's VLAN, on the host's
    switches: the likely cut between a host and its gateway."""
    port = _switch_port(m, h)
    if port is None:
        return ""
    sw, me = port
    vlan = me.access_vlan(sw.name)
    bits = []
    for q in sw.device:
        peer = q.peer
        if peer is None or not peer.device.has_ios or peer.device.kind not in SWITCHES:
            continue
        if not q.up or not peer.up:
            off = q if not q.up else peer
            bits.append(f"{off.device.name}.{off.name} (to {(peer if off is q else q).device.name}) is shut down")
        elif me.mode(q.name) == "trunk":
            allowed = me.allowed(q.name)
            if allowed is not None and vlan not in allowed[0]:
                bits.append(f"{sw.device.name}.{q.name} (`{allowed[1]}`) leaves out VLAN {vlan}")
    return f": on its switch, {'; '.join(bits)}" if bits else ""


class Skip(Exception):
    pass


def _acl_ok(m: Model, i: L3, way: str, s: Host, d: Host) -> bool:
    me = m.ios[i.dev]
    acl = _applied(me, i.name, way)
    if acl is None:
        return True
    entries = _acls(me.dev).get(acl)
    if entries is None:
        return False
    assert s.ip is not None and d.ip is not None
    return _verdict(entries, Packet(1, s.ip.ip, d.ip.ip, icmp=8)) and _verdict(
        entries, Packet(1, s.ip.ip, d.ip.ip, icmp=0)
    )


def check(net: Network, ios: dict[str, Ios], earlier: Iterable[Found]) -> list[Found]:
    """DHCP findings, then host-pair failures nothing in `earlier` already explains."""
    m = Model(net, ios)
    _layer2(m)
    _dhcp(m)
    found = list(m.findings)
    mh = Model(net, ios)  # what it would do with every plain finding put right
    _layer2(mh, hopeful=True)
    _dhcp(mh)
    for h in mh.hosts.values():  # same addresses as the real run
        if h.name in m.hosts:
            h.ip, h.gateway = m.hosts[h.name].ip, m.hosts[h.name].gateway
    found += _gaps(m, mh, list(earlier) + found)
    found += _odd_hosts(m, mh, [t for t, _d in list(earlier) + found])
    found += _narrow_hosts(m)
    named = {d for _t, devs in list(earlier) + found for d in devs}
    said = " ".join(t for t, _d in list(earlier) + found)
    hosts = sorted((h for h in m.hosts.values() if h.ip is not None and h.name not in m.opaque), key=lambda h: h.name)
    if len(hosts) < 2:
        return found
    tables = _routing(m, hopeful=False)
    hopeful = _routing(mh, hopeful=True)
    nat = any(ln.startswith("ip nat") for me in ios.values() for ln in me.dev.running_config)
    unsure = any(  # routing the model doesn't follow: then it says nothing about missing routes
        ln.startswith(("router bgp", "interface Tunnel")) or "virtual-link" in ln
        for me in ios.values()
        for ln in me.dev.running_config
    )
    routes_set = {n for n, me in ios.items() if me.procs or me.statics}
    lonely = _lonely_statics(m)
    found += [f for f, _line in lonely]
    found += _backbone(m)
    lonely_lines = {line for _f, line in lonely}
    stops: dict[tuple[object, ...], tuple[Stop, list[tuple[str, str]]]] = {}
    for s in hosts:
        for d in hosts:
            if s is d or s.gateway is None:
                continue
            if _behind_opaque(m, s) or _behind_opaque(m, d):
                continue
            try:
                stop = _trace(m, tables, s, d)
            except Skip:
                continue
            if stop is None:
                continue
            if stop.kind in ("route", "loop", "hop") and unsure:
                continue
            if stop.kind == "route" and stop.at not in routes_set:
                continue  # it routes nothing at all: what it's meant to reach isn't in the file
            if stop.kind == "route" and nat and d.ip is not None and d.ip.ip.is_private:
                continue  # behind NAT a private address is meant to be unreachable from outside
            if stop.kind in ("route", "loop", "hop", "gateway", "deliver"):
                try:
                    again = _trace(mh, hopeful, mh.hosts[s.name], mh.hosts[d.name])
                    if again is None or again.key != stop.key:
                        continue  # a plain check names what breaks it (an adjacency, a network statement)
                except Skip:
                    continue
            near = _path_devices(m, s) | _path_devices(m, d)
            if stop.kind in ("gateway", "deliver") and (set(stop.devices) | near) & named:
                continue
            if stop.kind == "hop" and (stop.key[2] in lonely_lines or f"`{stop.key[2]}`" in said):
                continue
            entry = stops.setdefault(stop.key, (stop, []))
            entry[1].append((s.name, d.name))
    by_cause: dict[str, list[tuple[str, tuple[str, ...]]]] = {}
    for stop, pairs in stops.values():
        text, devs = _say(m, tables, stop, pairs)
        hint = text.split(" reaches it by `")[1].split("`")[0] if " reaches it by `" in text else None
        if hint is not None and f"`{hint}`" in said:
            continue  # the static route it rests on is already reported
        cause = text.split(" stop there): ", 1)[1] if " stop there): " in text else ""
        if cause:
            by_cause.setdefault(cause, []).append((text, devs))
        else:
            found.append((text, devs))
    for cause, items in by_cause.items():  # several routers missing a route for one reason: one finding
        if len(items) == 1:
            found.append(items[0])
            continue
        names = [t.split(" has no route")[0] for t, _d in items]
        nets = sorted({t.split(" has no route to ")[1].split(" (pings")[0] for t, _d in items})
        devs_all = tuple(dict.fromkeys(d for _t, ds in items for d in ds))
        found.append((f"{', '.join(names)} have no route to {', '.join(nets)}: {cause}", devs_all))
    return found


def _gaps(m: Model, mh: Model, earlier: list[Found]) -> list[Found]:
    """Faults a troubleshooting lab stacks on one link, judged per router whether or not the
    link works yet: a router port with no address facing an addressed one or hosts, a link or
    LAN its router's routing statements leave out, RIP versions that differ across a cable,
    and hosts with no gateway or no router in their VLAN."""
    said = [t for t, _d in earlier]
    out: list[Found] = []
    net, ios = m.net, m.ios
    hosts_on: dict[object, list[str]] = defaultdict(list)  # by cable, shut ports and all
    for h in mh.hosts.values():
        hosts_on[h.seg].append(h.name)

    def known(prefix: str, *bits: str) -> bool:
        return any(t.startswith(prefix) and all(b in t for b in bits) for t in said)

    # a router port with no address
    for (n, port), seg in sorted(mh.port_seg.items(), key=lambda kv: kv[0]):
        me = ios[n]
        if n in m.opaque or port not in me.dev.ports or (me.dev.kind in SWITCHES and not me.routed(port)):
            continue
        if port in me.addrs or me.tags(port) or me.dev.ports[port].module in _ESW:
            continue
        link = net.link_at(n, port)
        if link is None:
            continue
        far = link.other(me.dev[port])
        fi = ios.get(far.device.name)
        if fi is not None and far.name in fi.addrs and (far.device.kind == "Router" or fi.routed(far.name)):
            out.append(
                (
                    f"{n}.{port} has no IP address, but it's cabled to {far.device.name}.{far.name} "
                    f"({fi.addrs[far.name][0].with_prefixlen})",
                    (n, far.device.name),
                )
            )
            continue
        users = sorted(hosts_on.get(seg, []))
        if users and not any(i.seg == seg for i in mh.l3):
            out.append((f"{n}.{port} has no IP address, but hosts are on its segment: {', '.join(users)}", (n, *users)))

    # links and LANs left out of the routing statements, and RIP versions, cable by cable
    for link in net.links:
        try:
            a, b = link.ports
        except PktError:
            continue
        for p, q in ((a, b), (b, a)):
            n = p.device.name
            mi = ios.get(n)
            if mi is None or n not in m.routers or p.name not in mi.addrs:
                continue
            iface = mi.addrs[p.name][0]
            qn = q.device.name
            them = ios.get(qn)
            if them is None or qn not in m.routers:
                continue
            for kind in IGPS:
                ours, theirs = mi.runs(kind), them.runs(kind)
                if not ours or not theirs:
                    continue
                if any(mi.covers(pr, p.name, iface) is not None for pr in ours):
                    continue
                other_shared = any(
                    any(mi.covers(pr, p.name, iface) is not None for pr in mi.runs(k)) and them.runs(k)
                    for k in IGPS
                    if k != kind
                )
                q_cov = q.name in them.addrs and any(
                    them.covers(pr, q.name, them.addrs[q.name][0]) is not None for pr in theirs
                )
                if other_shared and not q_cov:
                    continue  # the link runs another protocol both share: a design choice
                q_same = q.name in them.addrs and them.addrs[q.name][0].network == iface.network
                if q_same and not q_cov:
                    continue  # neither end runs it on a working link: a boundary, by design
                if known(f"{n} and {qn} both run {NAMES[kind]}") or known(
                    f"{qn} and {n} both run {NAMES[kind]}", f"{n}.{p.name}"
                ):
                    continue
                out.append(
                    (
                        f"{n}.{p.name} ({iface.with_prefixlen}) is cabled to {qn}, which runs {NAMES[kind]} too, "
                        f"but {n}'s {NAMES[kind]} network statements don't cover it",
                        (n, qn),
                    )
                )
        if a.device.has_ios and b.device.has_ios:
            ia, ib = ios.get(a.device.name), ios.get(b.device.name)
            if ia is None or ib is None or not ia.runs("rip") or not ib.runs("rip"):
                continue
            va, vb = ia.rip_version(ia.runs("rip")[0]), ib.rip_version(ib.runs("rip")[0])
            if va != vb and not known("RIP version mismatch", f"{a.device.name}.{a.name}", f"{b.device.name}.{b.name}"):
                say = {1: "version 1 (no `version 2`)", 2: "version 2"}
                out.append(
                    (
                        f"RIP version mismatch across the cable {a.device.name}.{a.name} to {b.device.name}.{b.name}: "
                        f"{a.device.name} runs {say[va]}, {b.device.name} runs {say[vb]}",
                        (a.device.name, b.device.name),
                    )
                )

    # a LAN with hosts on its segment that the router's protocols leave out (shut or misaddressed too)
    for (n, port), seg in sorted(mh.port_seg.items(), key=lambda kv: kv[0]):
        me = ios[n]
        igps = [p for p in me.procs if p.kind in IGPS]
        users = sorted(hosts_on.get(seg, []))
        if not igps or not users or port not in me.addrs or n in m.opaque:
            continue
        if any(_starts(ln, "redistribute", "connected") is not None for p in me.procs for ln in p.body):
            continue
        if any(_starts(ln, "default-information", "originate") is not None for p in me.procs for ln in p.body):
            continue
        iface = me.addrs[port][0]
        if any(me.covers(p, port, iface) is not None for p in igps) or any(t.startswith(f"{n}.{port} (") for t in said):
            continue
        if sum(1 for o, x in ios.items() if o != n and o in m.routers and any(q.kind in IGPS for q in x.procs)) == 0:
            continue
        mine = {i.ip for i, _u in me.addrs.values()}
        if any(
            prefix.supernet_of(iface.network) and len(ln.split()) > 4 and _ip(ln.split()[4]) in mine
            for o, x in ios.items()
            if o != n
            for prefix, ln in x.statics
        ):
            continue
        kinds = " and ".join(sorted({NAMES[p.kind] for p in igps}))
        out.append(
            (
                f"{n}.{port} ({iface.network}, with {', '.join(users)}) isn't in any of {n}'s {kinds} network "
                f"statements, so {n} doesn't advertise it",
                (n,),
            )
        )

    # hosts: no gateway though a router is on the segment; no router in the host's VLAN
    vlan_nets = _vlan_subnets(mh)
    routed_segs = {i.seg for i in mh.l3 if i.dev in mh.routers} | set(mh.port_seg.values())
    for h in sorted(mh.hosts.values(), key=lambda h: h.name):
        if h.name in m.opaque:
            continue
        if not h.dhcp and h.ip is None:
            continue
        if not h.dhcp and (
            h.gateway is None
            and h.seg in routed_segs
            and not any(t.startswith(f"{h.name} has no default gateway") for t in said)
        ):
            near = sorted({r for (r, _p), seg in mh.port_seg.items() if seg == h.seg})
            out.append(
                (f"{h.name} has no default gateway, and {', '.join(near) or 'a router'} is on its LAN", (h.name, *near))
            )
        if (wrong := _vlan_one(mh, h, vlan_nets, said)) is not None:
            out.append(wrong)
            continue
        if h.seg not in routed_segs and any(s in routed_segs for s in _same_switches(mh, h)):
            if any(set(d) & (mh.seg_devices.get(h.seg, set()) - {h.name}) for _t, d in earlier):
                continue  # a finding already names a device on its segment
            where = _access_port(mh, h)
            out.append(
                (
                    f"{h.name}{where or ''} has no router on its segment, though other VLANs on those switches do"
                    f"{_why_cut(mh, h)}",
                    (h.name,),
                )
            )
            continue
        # a host left in VLAN 1 where every other host port on its switch has a VLAN of its own
        at = _switch_port(mh, h)
        if at is not None and not h.dhcp:
            sp, me = at
            if (
                me.mode(sp.name) != "trunk"
                and me.access_vlan(sp.name) == 1
                and not any(_starts(ln, "switchport", "access", "vlan") for ln in me.body(sp.name))
            ):
                others = [
                    me.access_vlan(q.name)
                    for q in sp.device
                    if q.name != sp.name and q.link is not None and q.peer is not None and not q.peer.device.has_ios
                ]
                vlan_said = any(t.startswith(f"{h.name} is on ") for t in said)  # its VLAN is reported already
                if others and all(v != 1 for v in others) and not vlan_said:
                    out.append(
                        (
                            f"{h.name} is on {sp.device.name}.{sp.name}, which has no VLAN set (VLAN 1), while every "
                            f"other host on {sp.device.name} is in a VLAN of its own",
                            (h.name, sp.device.name),
                        )
                    )
    return out


def _vlan_subnets(m: Model) -> dict[Net, set[int]]:
    """Each subnet and the VLANs it is seen in: a router sub-interface's dot1Q tag, a switch's
    `interface VlanN`, or a static host on an access port with `switchport access vlan N`."""
    seen: dict[Net, set[int]] = defaultdict(set)
    for me in m.ios.values():
        for port, (iface, _up) in me.addrs.items():
            tag = me.dot1q(port) if "." in port else None
            if tag is not None:
                seen[iface.network].add(tag[0])
            elif port.lower().startswith("vlan") and port[4:].isdigit():
                seen[iface.network].add(int(port[4:]))
    for h in m.hosts.values():
        at = _switch_port(m, h)
        if h.ip is None or h.dhcp or at is None:
            continue
        sp, me = at
        if me.mode(sp.name) != "trunk" and any(
            _starts(ln, "switchport", "access", "vlan") is not None for ln in me.body(sp.name)
        ):
            seen[h.ip.network].add(me.access_vlan(sp.name))
    return seen


def _vlan_one(m: Model, h: Host, vlan_nets: dict[Net, set[int]], said: list[str]) -> Found | None:
    """A static host on a switch port left in VLAN 1 (no `switchport access vlan`) whose address
    belongs to one other VLAN's subnet, and with nothing in VLAN 1 that could serve it: it was
    plugged into the wrong port (or the port was never given its VLAN). Said whatever else is
    wrong nearby, since moving the cable is a fix of its own."""
    at = _switch_port(m, h)
    if at is None or h.dhcp or h.ip is None or h.name in m.opaque:
        return None
    sp, me = at
    if me.mode(sp.name) == "trunk" or any(
        _starts(ln, "switchport", "access", "vlan") is not None for ln in me.body(sp.name)
    ):
        return None
    if any(t.startswith(f"{h.name} is on ") for t in said):
        return None  # its VLAN is reported already
    if any(i.seg == h.seg and h.ip.ip in i.iface.network for i in m.l3):
        return None  # something in VLAN 1 here has its subnet: it may well work
    homes = [(n, v) for n, v in vlan_nets.items() if h.ip.ip in n]
    vlans = {v for _n, vs in homes for v in vs}
    if len(vlans) != 1 or 1 in vlans:
        return None
    (vlan,) = vlans
    subnet = min((n for n, _v in homes), key=lambda n: n.prefixlen)
    return (
        f"{h.name} is on {sp.device.name}.{sp.name}, which has no VLAN set (VLAN 1), but its address "
        f"{h.ip.ip} is in {subnet}, VLAN {vlan}'s subnet",
        (h.name, sp.device.name),
    )


def _odd_hosts(m: Model, mh: Model, said: list[str]) -> list[Found]:
    """A static host whose subnet differs from the other hosts on its LAN, where at least two
    of them agree, and none of the LAN's router ports says otherwise."""
    out: list[Found] = []
    by_seg: dict[object, list[Host]] = defaultdict(list)
    for h in mh.hosts.values():
        if h.ip is not None and not h.dhcp and h.name not in m.opaque:
            by_seg[h.seg].append(h)
    for seg, hosts in by_seg.items():
        if len(hosts) < 3:
            continue
        nets: dict[Net, list[str]] = defaultdict(list)
        for h in hosts:
            assert h.ip is not None
            nets[h.ip.network].append(h.name)
        (common, agree), *_ = sorted(nets.items(), key=lambda kv: -len(kv[1]))
        if len(agree) < 2 or len(nets) == 1:
            continue
        routers_here = [i.iface.network for i in mh.l3 if i.seg == seg]
        for net_, names in nets.items():
            if net_ == common or len(names) >= len(agree) or net_ in routers_here:
                continue
            for name in names:
                if any(
                    t.startswith(name) and ("subnet" in t or "more than one" in t or t.startswith(f"{name} is on "))
                    for t in said
                ):
                    continue  # its address, or its VLAN, is reported already
                out.append(
                    (
                        f"{name} is in {net_}, but the other hosts on its LAN ({', '.join(sorted(agree)[:3])}) "
                        f"are in {common}",
                        (name,),
                    )
                )
    return out


def _narrow_hosts(m: Model) -> list[Found]:
    """A static host with a /30 (or narrower) mask and no gateway inside it, where no device in
    the file has the one other address the mask allows: nothing can ever answer it, so the mask
    is the fault (a host behind an unaddressed router port has nothing else to judge it by)."""
    out: list[Found] = []
    held = {i.ip for me in m.ios.values() for i, _u in me.addrs.values()}
    held |= {h.ip.ip for h in m.hosts.values() if h.ip is not None}
    for h in sorted(m.hosts.values(), key=lambda h: h.name):
        if h.ip is None or h.dhcp or h.name in m.opaque or h.ip.network.prefixlen < 30:
            continue
        if h.gateway is not None and h.gateway in h.ip.network:
            continue  # a gateway inside it: the gateway checks judge that
        room = [a for a in h.ip.network.hosts() if a != h.ip.ip]
        if any(a in held for a in room):
            continue
        what = f"room for only {', '.join(map(str, room))} besides itself" if room else "no room for any other address"
        out.append(
            (
                f"{h.name}'s mask {h.ip.netmask} (/{h.ip.network.prefixlen}) leaves {what}, and no device "
                "in the file has that address, so it can't reach anything",
                (h.name,),
            )
        )
    return out


def _switch_port(m: Model, h: Host) -> tuple[Port, Ios] | None:
    link = m.net.link_at(h.name, h.port)
    if link is None:
        return None
    far = link.other(m.net.device(h.name)[h.port])
    me = m.ios.get(far.device.name)
    if me is None or far.device.kind not in SWITCHES or me.routed(far.name):
        return None
    return far, me


def _same_switches(m: Model, h: Host) -> set[object]:
    """Segments of other hosts on the same switches as h."""
    sws = {d for d in m.seg_devices.get(h.seg, set()) if d in m.ios and m.ios[d].dev.kind in SWITCHES}
    return {seg for seg, devs in m.seg_devices.items() if seg != h.seg and devs & sws}


def _lonely_statics(m: Model) -> list[tuple[Found, str]]:
    """Static routes out an interface (no next hop) onto a segment with no other router:
    only a router there could take traffic for a network that isn't on it."""
    out: list[tuple[Found, str]] = []
    for n, me in m.ios.items():
        if n not in m.routers:
            continue
        for prefix, line in me.statics:
            w = line.split()[4:]
            if not w or _ip(w[0]) is not None or (len(w) > 1 and _ip(w[1]) is not None):
                continue
            from ._netlogic import _canon

            i = next((i for i in m.l3 if i.dev == n and i.name == _canon(w[0])), None)
            if i is None or i.iface.network.overlaps(prefix) or i.name.startswith(("Serial", "Null")):
                continue
            others = [j for j in m.l3 if j.seg == i.seg and j.dev != n and j.dev in m.routers]
            if others:
                continue
            on = sorted(m.seg_devices.get(i.seg, set()) - {n})
            out.append(
                (
                    (
                        f"{n}: `{line}` sends {prefix} out {i.name}, but no router is on that segment "
                        f"({i.iface.network}{', with ' + ', '.join(on) if on else ''}) to take it",
                        (n,),
                    ),
                    line,
                )
            )
    return out


def _backbone(m: Model) -> list[Found]:
    """OSPF area 0 in more than one piece inside one OSPF network: routers in different
    pieces don't pass each other's inter-area routes."""
    adj = _neighbours(m, "ospf", hopeful=False, loose=True)
    joined = _Union()
    zero = _Union()
    in_zero: set[str] = set()
    for n in m.routers:
        me = m.ios[n]
        for p in me.runs("ospf"):
            for i in m.l3:
                if i.dev == n and me.covers(p, i.name, i.iface) == "0":
                    in_zero.add(n)
                    zero.find(n)
        joined.find(n)
    for x, y, px, py, _a in adj:
        joined.join(x.dev, y.dev)
        mx, my = m.ios[x.dev], m.ios[y.dev]
        if mx.covers(px, x.name, x.iface) == "0" and my.covers(py, y.name, y.iface) == "0":
            zero.join(x.dev, y.dev)
    pieces: dict[object, dict[object, list[str]]] = defaultdict(lambda: defaultdict(list))
    for n in sorted(in_zero):
        pieces[joined.find(n)][zero.find(n)].append(n)
    out = []
    for parts in pieces.values():
        if len(parts) > 1:
            text = " | ".join(", ".join(p) for p in parts.values())
            devs = tuple(n for p in parts.values() for n in p)
            out.append((f"OSPF area 0 is in {len(parts)} pieces that no area 0 link joins: {text}", devs))
    return out


def _behind_opaque(m: Model, h: Host) -> bool:
    return bool(m.seg_devices.get(h.seg, set()) & m.opaque)


def _path_devices(m: Model, h: Host) -> set[str]:
    return set(m.seg_devices.get(h.seg, set()))


def _say(m: Model, tables: dict[str, list[Route]], stop: Stop, pairs: list[tuple[str, str]]) -> Found:
    who = ", ".join(f"{a} to {b}" for a, b in pairs[:3]) + (f" and {len(pairs) - 3} more" if len(pairs) > 3 else "")
    if stop.kind == "route":
        here = stop.at
        missing = sorted({_net_of(m, b) for _a, b in pairs}, key=lambda n: (int(n.network_address), n.prefixlen))
        hint, devs = _why_missing(m, tables, here, missing)
        text = f"{here} has no route to {', '.join(str(n) for n in missing)} (pings {who} stop there){hint}"
        return text, (here, *devs)
    if stop.kind == "loop":
        return f"Pings {who} loop: {stop.detail}", stop.devices
    if stop.kind == "hop":
        line = stop.key[2]
        return f"{stop.at}: `{line}`: {stop.detail} (pings {who} stop there)", stop.devices
    if "{who}" in stop.detail:
        return stop.detail.replace("{who}", ", ".join(sorted({b for _a, b in pairs}))), stop.devices
    return f"{stop.detail} (pings {who})", stop.devices


def _net_of(m: Model, host: str) -> Net:
    h = m.hosts[host]
    assert h.ip is not None
    return h.ip.network


def _why_missing(
    m: Model, tables: dict[str, list[Route]], here: str, missing: list[Net]
) -> tuple[str, tuple[str, ...]]:
    """A router that has the route by a static or connected route but doesn't share it with
    the routing protocol `here` runs."""
    kinds = {p.kind for p in m.ios[here].procs if p.kind in IGPS}
    for n, table in sorted(tables.items()):
        if n == here:
            continue
        for net in missing:
            r = _lookup(table, net.network_address)
            if r is None or r.source != "static":
                continue
            theirs = [p for p in m.ios[n].procs if p.kind in kinds]
            if not theirs:
                continue
            p = theirs[0]
            want = (
                "default-information originate"
                if r.prefix.prefixlen == 0 and p.kind == "ospf"
                else "redistribute static"
            )
            return (
                f": {n} reaches it by `{r.line}` but doesn't put that route into {NAMES[p.kind]} "
                f"(no `{want}` under {p.label})",
                (n,),
            )
    idle = sorted(
        n
        for n, me in m.ios.items()
        if n != here
        and not any(p.prefixlen == 0 for p, _l in me.statics)
        and any(
            _starts(ln, "default-information", "originate") is not None and "always" not in ln.split()
            for p in me.runs("ospf")
            for ln in p.body
        )
    )
    outside = all(  # the missing networks sit only on routers that run no routing protocol
        not any(i.iface.network.overlaps(n) and any(q.kind in IGPS for q in m.ios[i.dev].procs) for i in m.l3)
        for n in missing
    )
    if idle and kinds and outside and not any(any(r.prefix.prefixlen == 0 for r in t) for t in tables.values()):
        return (
            f": no router has a default route; {idle[0]} has `default-information originate` but no default "
            "of its own to send",
            (idle[0],),
        )
    own = [ln for pre, ln in m.ios[here].statics if any(pre.overlaps(_classful(n.network_address)) for n in missing)]
    if own:
        return f"; its {', '.join(f'`{ln}`' for ln in own)} doesn't cover them", ()
    return "", ()


__all__ = ["_group", "_mac", "check"]
