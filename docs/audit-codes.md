# Audit codes

Every finding `pktlib audit` prints has a code. `pktlib explain CODE` prints the same text.
This page is generated from `src/pktlib/_codes.py` (`uv run python scripts/audit_codes.py`);
a test fails if it's out of date.

Severity: **error** breaks connectivity or the file contradicts itself; **warning** is likely
wrong but could be meant; **note** is good practice a marker looks for (`--hardening`).

## PT14xx: saved config and boot

### PT1404: a fault a reload brings back (error)

Audited with each device's startup-config in place of its running-config, the file has a fault it doesn't have now: a reload (or a power cycle) brings it back.
- why: the saved startup-config has this fault; the running config doesn't
- fix: fix the running config if needed, then `copy running-config startup-config` on the device named

## PT01xx: addressing

### PT0101: not an IPv4 address and mask (error)

The address field of a port doesn't parse as an IPv4 address with a mask.
- why: a damaged or hand-edited file: the port has no usable address
- fix: on {dev}: interface {port} / ip address A.B.C.D M.M.M.M

### PT0102: a port has its subnet's network or broadcast address (error)

A router port can't take the first or last address of its subnet. Packet Tracer drops it silently on load and the port comes up with no address.
- why: Packet Tracer 8.2 drops such an address when it loads the file, so the port has none
- fix: on {dev}: interface {port} / ip address <a host address in {net}>

### PT0103: two ports on one router in overlapping subnets (error)

Each port on a router needs its own subnet. Packet Tracer drops an address that overlaps one already configured on another port.
- why: Packet Tracer replays the config in order and drops the later address
- fix: on {dev}: interface {port} / ip address <an address in a subnet of its own>

### PT0104: an address on more than one port (error)

The same IPv4 address is on two ports (a router and a host, two hosts, two routers). A shut port with no cable doesn't count.
- why: traffic for this address reaches one of the ports, not both
- fix: give each port its own address; check which one the brief means to have {ip}

### PT0105: a MAC address on more than one device (error)

Two devices share a MAC address, almost always from copying a device in a file.
- why: usually a copied device; switches can't tell the two apart
- fix: delete one copy and add a fresh device from the palette

### PT0106: an IPv6 link-local address on more than one device (error)

Two devices have the same IPv6 link-local address.
- why: neighbours on a link need different link-local addresses
- fix: set `ipv6 address FE80::n link-local` with a different n on each

### PT0107: the two ends of a cable are in different subnets (error)

Both ends of a cable need addresses in the same subnet (same network, same mask).
- why: nothing on this link can talk until both ends share a subnet; routing over it stops too
- fix: pick the subnet the brief gives and fix the end that's off: on {dev}: interface {port} / ip address ..., or on {dev2}: interface {port2} / ip address ...

### PT0108: a cabled host with no IP address (error)

A PC, server or printer is cabled but has neither a static address nor DHCP turned on.
- why: it can't reach anything until it has an address, static or from DHCP
- fix: on {dev}: Desktop > IP Configuration: set the address, mask and gateway (or DHCP)

### PT0109: a router port with no address facing an addressed one (error)

A router port is cabled to another router's addressed port but has no address itself.
- why: the link can't carry traffic or a routing protocol until both ends are addressed
- fix: on {dev}: interface {port} / ip address <the other address in {addr}'s subnet> / no shutdown

### PT0110: a router port with no address facing hosts (error)

Hosts are cabled (directly or through switches) to a router port that has no address.
- why: the hosts on this LAN have no gateway until the port has their gateway's address
- fix: on {dev}: interface {port} / ip address <the hosts' gateway address> <their mask> / no shutdown

## PT02xx: links and cables

### PT0201: a cabled port that's shut down (error)

A router port, or a switch port facing a host, is cabled but `shutdown`.
- why: a shut port passes nothing; Packet Tracer saves every router port shut until told otherwise
- fix: on {dev}: interface {port} / no shutdown

### PT0202: a serial DCE end with no clock rate (error)

The DCE end of a serial cable (the end with the clock symbol) needs `clock rate`.
- why: the DCE end of a serial cable sets the clock; without it the link stays down
- fix: on {dev}: interface {port} / clock rate 64000

### PT0203: a gigabit-only card cabled to a slower port (error)

The access point's stock card won't step down to 100 Mb/s.
- why: seen in Packet Tracer 8.2: the link stays red
- fix: fit the FastEthernet card the message names instead

### PT0204: the wrong kind of copper cable (error)

Straight-through joins a switch (or hub) to anything else; cross-over joins like to like: switch to switch, router to router, PC to router, PC to PC.
- why: the kind pktlib's connect() picks for these two ports, each seen bringing the link up in Packet Tracer 8.2; gigabit at both ends is never flagged
- fix: delete the cable and draw a {want} one between {dev} {port} and {dev2} {port2}

### PT0205: serial encapsulation differs at the two ends (error)

Both ends of a serial link need the same encapsulation; HDLC when nothing is set.
- why: PPP at one end and HDLC at the other keeps the line protocol down
- fix: make both ends match: on {dev}: interface {port} / encapsulation {eb_low}, or the reverse on {dev2}

### PT0206: a cable the file can't follow (error)

A cable record names a port the device doesn't have.
- why: the file names a port or device that isn't there; Packet Tracer may refuse it
- fix: re-draw the cable in Packet Tracer and save

### PT0207: a sub-interface on a port with no cable (error)

A router sub-interface sits on a physical port with no cable, usually the wrong port.
- why: its VLAN has no gateway: nothing reaches this sub-interface
- fix: move it to the port cabled to the switch: on {dev}: no interface {port}, then the same lines under the right port's sub-interface

## PT03xx: switching, VLANs and VTP

### PT0301: trunk at one end, access at the other (error)

Both ends of a link between switches should be trunks (or both access, in the same VLAN).
- why: tagged frames from the trunk end land in the access end's one VLAN
- fix: on {dev2}: interface {port2} / switchport mode trunk (with the same native VLAN as {dev})

### PT0302: a switch link that is access in two VLANs (error)

Two access ports cabled together in different VLANs bridge the VLANs.
- why: the link joins two VLANs into one
- fix: make it a trunk at both ends, or put both ends in one VLAN

### PT0303: native VLAN mismatch on a trunk (error)

Both ends of a trunk need the same native VLAN.
- why: untagged frames land in different VLANs at each end
- fix: on {dev2}: interface {port2} / switchport trunk native vlan {na} (or match {dev} to {nb})

### PT0304: a router's native sub-interface against the switch's native VLAN (error)

Only the router sub-interface for the trunk's native VLAN may say `native`.
- why: the router sends VLAN {tag} untagged and the switch puts it in VLAN {nb}
- fix: on {dev}: the sub-interface for VLAN {tag}: encapsulation dot1Q {tag} (no `native`), then re-add its ip address

### PT0305: a router tags the VLAN the switch sends untagged (error)

The router sub-interface for the trunk's native VLAN needs `encapsulation dot1Q N native`.
- why: the switch sends its native VLAN untagged, and the router has no native sub-interface to take it
- fix: on {dev}: interface {port} / encapsulation dot1Q {tag} native

### PT0306: router sub-interfaces cabled to an access port (error)

A router on a stick is cabled to a switch port that isn't a trunk.
- why: a router on a stick needs a trunk to carry its VLANs
- fix: on {dev2}: interface {port2} / switchport mode trunk

### PT0307: a trunk's allowed list leaves out a VLAN used beyond it (error)

A trunk that is the only path between two parts of the network must allow every VLAN used on both sides.
- why: hosts in VLAN {vlan} on the far side can't reach the rest of their VLAN or its gateway
- fix: on {dev}: interface {port} / switchport trunk allowed vlan add {vlan} (and its Port-channel, if bundled)

### PT0308: a switch between two users of a VLAN doesn't have it (error)

Every switch on the path of a VLAN needs that VLAN (or VTP to give it).
- why: a switch forwards only the VLANs in its own database
- fix: on {dev}: vlan {vlan}

### PT0309: a VTP client's VLAN isn't in the server's database (error)

VLANs used on a VTP client must exist on the VTP server of its domain.
- why: a VTP client can't create VLANs; it has what the server sends
- fix: on {srv}: vlan {vlan} (or fix the port's VLAN on {dev})

### PT0310: a transparent switch lacks a VLAN its ports use (error)

A VTP transparent switch needs its own VLANs created.
- why: a transparent switch keeps its own VLANs
- fix: on {dev}: vlan {vlan}

### PT0311: a router dot1Q tag no switch has (error)

A router sub-interface tags a VLAN that no switch behind it has.
- why: no switch carries VLAN {vlan}, so this sub-interface is nobody's gateway
- fix: on {dev}: interface {port} / encapsulation dot1Q <the VLAN its hosts are in>, then re-add its ip address

### PT0312: VTP domain differs across a trunk (error)

Servers and clients joined by trunks need the same VTP domain.
- why: switches in different domains ignore each other's VLAN updates
- fix: on the odd one out: vtp domain <the server's domain> (case matters)

### PT0313: VTP password differs across a trunk (error)

Servers and clients joined by trunks need the same VTP password.
- why: updates from the server are rejected by a switch with another password
- fix: on the odd one out: vtp password <the server's password> (case matters)

### PT0314: the config's vtp mode isn't the mode Packet Tracer runs (warning)

The running config text and the VTP mode Packet Tracer saved disagree.
- why: Packet Tracer 8.2 ignores a `vtp mode` line in a file and runs the saved mode (24 Nov 2026)
- fix: on {dev}: vtp mode {said} (typed at the CLI, then save)

### PT0315: both ends dynamic auto (error)

DTP auto answers a request for a trunk but never makes one.
- why: two auto ends wait for each other, and the link comes up as access in VLAN 1
- fix: on {dev} and {dev2}: interface ... / switchport mode trunk

### PT0316: a nonegotiate trunk facing a dynamic port (error)

A trunk with DTP off needs a trunk, not a dynamic port, at the other end.
- why: nonegotiate sends no DTP, so the dynamic end never becomes a trunk
- fix: on {dev2}: interface {port2} / switchport mode trunk / switchport nonegotiate

### PT0317: port security locks out the host on the cable (error)

The secure MACs fill the port's maximum and the host on the cable isn't one of them.
- why: the host's first frame is a violation
- fix: on {dev}: interface {port} / no switchport port-security mac-address ... / shutdown / no shutdown

### PT0318: a host's VLAN isn't its gateway's VLAN (error)

A host's access port must be in the VLAN of its gateway's sub-interface or SVI.
- why: the host can't reach its gateway: they're in different VLANs
- fix: on {dev}: interface {port} / switchport access vlan {vb} (or fix the gateway's VLAN)

### PT0319: a host in a VLAN no router serves (warning)

No router interface is in the host's VLAN, though other VLANs on the same switches have one.
- why: it can talk only to hosts in the same VLAN
- fix: put the port in a routed VLAN, or add a sub-interface or SVI for this one

### PT0320: a layer 3 switch without ip routing (error)

A multilayer switch acting as a gateway needs `ip routing`.
- why: without `ip routing` a 3560 routes nothing between its SVIs
- fix: on {dev}: ip routing

### PT0321: an address on a switchport (error)

A layer 3 switch port with an address must be a routed port.
- why: IOS takes an address only on a routed port or an SVI
- fix: on {dev}: interface {port} / no switchport / ip address ...

### PT0322: a routed port facing a trunk (error)

A routed port and a trunk don't match.
- why: a routed port sends untagged frames; the trunk puts them in its native VLAN
- fix: make the far end an access port in the right VLAN, or use an SVI on a trunk

### PT0323: a switch's default gateway off its management subnet (error)

A switch's `ip default-gateway` must be in the subnet of its management SVI.
- why: the switch can't be reached from other subnets
- fix: on {dev}: ip default-gateway <the router's address in the management subnet>

### PT0324: a switch's default gateway nobody has (error)

No device in the file has the address the switch uses as its default gateway.
- why: the switch answers its own subnet only
- fix: on {dev}: ip default-gateway <the router's address in the management subnet>

## PT04xx: spanning tree and EtherChannel

### PT0401: BPDU guard on a port facing a switch (error)

BPDU guard belongs on host ports, not on links between switches.
- why: the first BPDU from the switch err-disables the port
- fix: on {dev}: interface {port} / no spanning-tree bpduguard enable / shutdown / no shutdown

### PT0402: EtherChannel modes that can't bundle (error)

Both ends need one protocol (LACP active/passive, or PAgP desirable/auto) with at least one end starting it, or `on` at both ends. Channel numbers are local and don't have to match.
- why: no channel forms; the member links may still pass traffic one at a time
- fix: on {dev}: interface range ... / channel-group {na} mode active (LACP, with passive or active at {dev2})

### PT0403: an EtherChannel member left out at one end (error)

Every member at one end needs its partner at the other end in the same bundle.
- why: the bundle is a member short; the odd link runs on its own
- fix: on {dev2}: interface {port2} / channel-group <its bundle> mode <a matching mode>

### PT0404: a member port differs from its Port-channel (warning)

A member's mode, native VLAN or allowed list differs from its Port-channel's.
- why: members must match the Port-channel to bundle
- fix: on {dev}: put the same trunk settings on {po} and every member

## PT05xx: routing (any protocol) and static routes

### PT0501: a router with several networks and no routing (error)

A router in a multi-router network has no routing protocol and no static route.
- why: it can route between its own networks but nobody else learns them
- fix: on {dev}: a routing protocol with network statements, or static routes

### PT0502: a static route whose next hop is off every subnet (error)

A static route's next hop must be on one of the router's own subnets.
- why: IOS installs a static route only when it can reach the next hop
- fix: on {dev}: no {line}, then ip route ... <the neighbour's address on a connected link>

### PT0503: a static route to a next hop nobody has (error)

No device has the address a static route sends traffic to.
- why: nothing answers ARP for the next hop, so the traffic is dropped
- fix: on {dev}: no {line}, then ip route ... <the neighbour's real address>

### PT0504: a static route pointing back (error)

The next hop of a static route can only reach the network back through the router itself.
- why: the traffic goes back and forth, and the static route (AD 1) beats what the routing protocol knows
- fix: on {dev}: no {line}

### PT0505: a static route out a LAN with no router (error)

A static route by exit interface sends traffic onto a segment with hosts only.
- why: only a router on that segment could pass the traffic on, and there isn't one
- fix: on {dev}: no {line}

### PT0506: a routing protocol on one end of a link only (error)

Both routers run the protocol, but one side's network statements leave the shared link out.
- why: the routers never become neighbours on this link
- fix: on {dev}: router {proto_low} ... / network <a statement covering {net}>

### PT0507: a link to a neighbour left out of the network statements (error)

A router's link to another router running the same protocol isn't in its network statements (reported even when the link's addressing is broken too).
- why: no adjacency forms on this link until it's covered
- fix: on {dev}: router {proto_low} ... / network <a statement covering {addr}>

### PT0508: a LAN with hosts nothing advertises (error)

A router LAN with hosts isn't in any network statement, nor redistributed, nor covered by another router's static route to it.
- why: no other router learns this LAN, so its hosts get no replies from outside
- fix: on {dev}: router ... / network <a statement covering {net}>

### PT0509: passive-interface towards a neighbour (error)

Make only host LANs passive, never a link to another router.
- why: a passive interface sends no updates (RIP) or hellos (OSPF, EIGRP)
- fix: on {dev}: {proc} / no passive-interface {port}

### PT0510: an inbound ACL drops the neighbour's routing updates (error)

An inbound ACL must permit the routing protocol a neighbour on that link runs.
- why: the ACL's implicit deny eats the neighbour's updates, though pings across the link work
- fix: on {dev}: add a permit for {proto} above the end of ACL {acl}, or remove `ip access-group {acl} in`

### PT0511: redistribution in one direction only (error)

A router running two protocols should redistribute both ways.
- why: one side of the network can't reach the other
- fix: on {dev}: add the missing `redistribute` line under the process the message names

### PT0512: routes redistributed with no metric (error)

Redistribution into RIP or EIGRP needs a metric.
- why: RIP and EIGRP give routes from another protocol an unreachable metric unless one is set
- fix: on {dev}: {proc} / {line} metric <value> (or default-metric)

### PT0513: redistribution from a process that doesn't exist (error)

The process number in `redistribute ospf N` is the local OSPF process, not the area.
- why: nothing is redistributed
- fix: on {dev}: {proc} / no {line}, then redistribute <protocol> <the right process number> ...

### PT0514: an ACL that passes echo but not echo-reply (warning)

An ACL on a host LAN lets ICMP echo through but not its replies.
- why: pings from the hosts get out, but nobody gets an answer from them
- fix: on {dev}: permit echo-reply in ACL {acl} as well

## PT06xx: RIP

### PT0601: RIP version mismatch (error)

Both ends of a RIP link need the same version. No `version` line means version 1.
- why: a version 2 router ignores version 1 updates
- fix: on the version 1 end: router rip / version 2

### PT0602: RIP seed metric at the hop limit (warning)

A seed metric of 15 or more leaves no room for the routes to travel.
- why: RIP counts 16 as unreachable, so the routes die a hop or two away
- fix: on {dev}: router rip / redistribute ... metric 1

## PT07xx: OSPF

### PT0701: OSPF area mismatch (error)

Both ends of an OSPF link need the same area.
- why: routers with the link in different areas never become neighbours
- fix: put the link in one area on both routers' network statements

### PT0702: OSPF timers differ (error)

OSPF neighbours need the same hello and dead intervals.
- why: hello and dead intervals must match for an adjacency
- fix: on the odd end: interface ... / no ip ospf hello-interval / no ip ospf dead-interval

### PT0703: OSPF authentication differs (error)

OSPF neighbours need the same authentication type.
- why: one end expects authentication the other doesn't send
- fix: set the same `ip ospf authentication ...` at both ends (or remove it from both)

### PT0704: OSPF keys differ (error)

OSPF neighbours need the same key (and key number, for MD5).
- why: keys are case sensitive; a wrong key drops every hello
- fix: on one end: no ip ospf message-digest-key N md5 <old>, then the same key as the other end

### PT0705: a stub area flag on one side only (error)

Every router in a stub area must say so.
- why: the stub flag in the hellos differs, so they never become neighbours
- fix: add `area {area} stub` to every router in the area, or remove it from all

### PT0706: OSPF area 0 in pieces (error)

All of area 0 must be connected.
- why: an ABR takes inter-area routes only from area 0, so routes don't cross between the pieces
- fix: move the stray area 0 network into its proper area, or join the pieces with an area 0 link

### PT0707: two routers with one OSPF router-id (error)

Every OSPF router needs its own router-id.
- why: adjacency fails between routers with the same router-id
- fix: give one a new `router-id`, then `clear ip ospf process`

## PT08xx: EIGRP

### PT0801: EIGRP AS mismatch (error)

EIGRP neighbours need the same AS number.
- why: routers in different autonomous systems never become neighbours
- fix: use one AS number on both: router eigrp <AS>

### PT0802: EIGRP K-values differ (error)

EIGRP neighbours need the same K-values.
- why: neighbours with different metric weights never become neighbours
- fix: make `metric weights` match (or remove it) on both

## PT09xx: DHCP

### PT0901: a DHCP default-router outside the pool (error)

A pool's default-router must be in the pool's network.
- why: clients get a gateway they can't reach
- fix: on {dev}: ip dhcp pool {pool} / default-router <the router's address in {net}>

### PT0902: a DHCP default-router nobody has (error)

The default-router a pool hands out isn't any device's address.
- why: clients get an address but can't leave their subnet
- fix: on {dev}: ip dhcp pool {pool} / default-router <the gateway interface's address>

### PT0903: DHCP exclusions that leave nothing to lease (error)

Excluded addresses cover the whole pool.
- why: clients get no lease and fall back to 169.254.x.x
- fix: on {dev}: no ip dhcp excluded-address ..., then exclude only the router and static addresses

### PT0904: a static host inside a DHCP pool (warning)

Exclude static addresses from any pool that covers them.
- why: the pool can hand the same address to a client
- fix: on {dev}: ip dhcp excluded-address {ip} (or move {host} to DHCP)

### PT0905: DHCP clients with no pool or relay (error)

Clients on this segment have no pool for their subnet on the router, and no relay.
- why: the clients get no lease
- fix: on {dev}: ip dhcp pool ... / network {net_addr} ..., or interface {port} / ip helper-address <the server>

### PT0906: a DHCP pool for a network no interface serves (error)

No interface of the router is in the pool's network and no relay points at it.
- why: no client is ever offered an address from it
- fix: on {dev}: ip dhcp pool {pool} / network <the right network>

## PT10xx: hosts and gateways

### PT1001: a host with no default gateway (error)

A host on a LAN with a router port has no gateway.
- why: it can reach its own subnet only
- fix: on {host}: Desktop > IP Configuration > Default Gateway: the router's address on its LAN

### PT1002: a host gateway that nobody has (error)

A host's gateway isn't any router's address.
- why: traffic off the subnet goes nowhere
- fix: on {host}: Default Gateway: the router's address on its LAN

### PT1003: a host gateway outside its subnet (error)

A host's gateway isn't in its subnet.
- why: a host can only use a gateway on its own subnet
- fix: on {host}: fix the address, mask or gateway

### PT1004: a host's network isn't its gateway's (error)

A host's address and mask must give the same network as its gateway interface.
- why: the host and its gateway disagree on the subnet; some addresses become unreachable
- fix: fix the mask on {host} or on {dev}: interface {port}

### PT1005: a shut interface hosts use as gateway (error)

A shut sub-interface or SVI is a host's gateway.
- why: the hosts' gateway is down
- fix: on {dev}: interface {port} / no shutdown

## PT11xx: config Packet Tracer drops

### PT1101: config Packet Tracer drops (error)

Config Packet Tracer 8.2 was seen refusing: the rest of the config still runs.
- why: Packet Tracer drops the line silently when it loads (or reloads) the file
- fix: on {dev}: use the form the message gives instead

## PT12xx: hardening

### PT1201: a trunk port still carrying an access VLAN (note)

A trunk port with a leftover `switchport access vlan`.
- why: markers look for it: a port is access or trunk, not both
- fix: on {dev}: interface {port} / no {line}

### PT1202: a trunk with DTP on (note)

Every trunk port should have `switchport nonegotiate`.
- why: markers look for it: DTP lets a device negotiate a trunk
- fix: on {dev}: interface {port} / switchport nonegotiate

### PT1203: VTY lines that take Telnet (note)

VTY lines on a device with an RSA key should take SSH only.
- why: on a device with an SSH key, markers expect SSH only
- fix: on {dev}: {line} / transport input ssh

### PT1204: RIP version 2 with auto-summary on (note)

RIP v2 summarises at classful boundaries unless told not to.
- why: labs ask for `no auto-summary` with version 2; it matters with discontiguous networks
- fix: on {dev}: router rip / no auto-summary

### PT1205: a trunk on a port with no cable (note)

A port set to trunk that the topology leaves uncabled.
- why: markers look for it: a trunk nobody uses hands every VLAN to whoever plugs in
- fix: on {dev}: interface {port} / switchport mode access / shutdown

## PT02xx: links and cables

### PT0208: a powered-off device others depend on (error)

A device that is cabled to others, or is their gateway, is switched off.
- why: nothing passes through a device that's switched off; everything behind it follows from this
- fix: click {dev}, Physical tab, and press the power button

### PT0209: config for a port whose module isn't fitted (warning)

The config names an interface that only exists with a module the device doesn't have.
- why: the module that has this port isn't in the router, so the port, and any cable to it, doesn't exist
- fix: on {dev}: power off, fit the module (a WIC/HWIC for serial ports), power on, re-cable

### PT0210: a router missing the serial card its link needs (error)

A router with empty slots and no serial port, whose routing statement covers another router's uncabled serial port.
- why: its routing points at a serial link, and another router's serial port in that network waits with no cable: the card, and the cable with it, are missing
- fix: on {dev}: `copy run start`, power off, fit a serial card (HWIC-2T or WIC-2T), power on, cable it to the waiting serial port and give the new port its address

## PT10xx: hosts and gateways

### PT1010: a host with IP settings but no cable (warning)

A PC, server or printer has an address but no cable.
- why: it was set up to be on a LAN, but nothing connects it (look for a free port of the right kind on its switch)
- fix: cable {host} to a free port on its LAN's switch, in the right VLAN

## PT01xx: addressing

### PT0111: a serial link wider than the file's other serial links (warning)

Both ends of a serial cable share a mask wider than /30 while the file's other serial links are /30.
- why: a point-to-point link needs two addresses; the other serial links are /30, so this one was meant to be too
- fix: on {dev} and {dev2}: give the link a /30 (255.255.255.252), one address at each end

## PT08xx: EIGRP

### PT0804: eigrp stub on a router others reach the network through (error)

`eigrp stub` on a router that other EIGRP routers depend on to reach the rest.
- why: a stub router advertises only its own networks, so routers behind it learn nothing beyond it, and nothing learns theirs
- fix: on {dev}: {proc} / no {line}

## PT05xx: routing (any protocol) and static routes

### PT0515: a network statement that matches no interface (warning)

Each network statement should match at least one of the router's interfaces.
- why: a statement that matches no interface puts nothing into the protocol
- fix: on {dev}: {proc} / no {line}, then a statement for the network meant

### PT0516: no routing protocol in common across a cable (error)

Two routers cabled together run different routing protocols with none in common.
- why: the two routers never exchange routes over this link, and nobody redistributes between them here
- fix: run one protocol on both ends of the link (or redistribute on a router that runs both)

### PT0517: `default-information originate` with no default (note)

OSPF originates a default only when the router has a default route of its own, unless `always` is given.
- why: harmless on its own: without `always`, a router sends a default only when it has one
- fix: on {dev}: ip route 0.0.0.0 0.0.0.0 <next hop to the outside> (or `default-information originate always`)

### PT0518: a default route kept to one router (error)

The only router with a default route doesn't share it with the rest of its OSPF network.
- why: the other OSPF routers have no way out
- fix: on {dev}: router ospf <id> / default-information originate

## PT07xx: OSPF

### PT0708: redistribution into OSPF without `subnets` (error)

Redistributing subnetted routes into OSPF needs `subnets`.
- why: without `subnets`, OSPF takes in only whole classful networks
- fix: on {dev}: {proc} / {line} subnets

## PT08xx: EIGRP

### PT0803: EIGRP AS differs across a cable (error)

Two routers cabled together run EIGRP with different AS numbers (whatever the link's addressing).
- why: routers in different autonomous systems never become neighbours
- fix: use one AS number: router eigrp <AS> on both

## PT06xx: RIP

### PT0603: RIP auto-summary over a split classful network (warning)

Subnets of one classful network sit on routers separated by other networks, and RIP summarises them.
- why: each router advertises the whole classful network, so routes to the far subnets get confused
- fix: on each router named: router rip / no auto-summary

### PT0604: RIP version 1 over a split classful network (warning)

Subnets of one classful network sit on routers separated by other networks, and RIP version 1 runs there.
- why: version 1 is classful: it summarises at the boundary whatever `no auto-summary` says, so routes to the far subnets get confused
- fix: on each router named: router rip / version 2 (and no auto-summary)

## PT03xx: switching, VLANs and VTP

### PT0325: a switch's management interface is shut (warning)

The SVI in the subnet of a switch's default gateway is shut down.
- why: the switch can't be reached for management
- fix: on {dev}: interface {port} / no shutdown

### PT0327: a host in VLAN 1 with another VLAN's address (error)

A host plugged into a port left in VLAN 1, though its address is in another VLAN's subnet.
- why: its address belongs to that VLAN (a router sub-interface, a VLAN interface or other hosts are in it), but the port puts it in VLAN 1, where nothing has that subnet
- fix: move {host}'s cable to a port in VLAN {vlan}, or on {dev}: interface {port} / switchport mode access / switchport access vlan {vlan}

### PT0326: a host left in VLAN 1 (warning)

A host port with no VLAN set, among host ports that all have one.
- why: every other host port on the switch is in a VLAN of its own
- fix: on {dev}: interface {port} / switchport mode access / switchport access vlan <the host's VLAN>

## PT10xx: hosts and gateways

### PT1006: a host with no network card (warning)

A PC, server or printer has no Ethernet port.
- why: without a NIC the host can't be cabled
- fix: on {host}: power off, fit a NIC module (PT-HOST-NM-1CFE), power on, cable it

### PT1007: a host on a trunk port (error)

A host's switch port should be an access port in the host's VLAN.
- why: the host lands in the trunk's native VLAN
- fix: on {dev}: interface {port} / switchport mode access / switchport access vlan <the host's VLAN>

## PT14xx: saved config and boot

### PT1401: nothing saved (warning)

A configured device has no startup-config.
- why: a reload loses the whole config
- fix: on {dev}: copy running-config startup-config

### PT1402: the saved config differs from the running one (warning)

A device's startup-config isn't its running-config.
- why: a reload goes back to the saved config
- fix: on {dev}: copy running-config startup-config (once the running config is right)

### PT1403: a config register that skips the saved config (error)

The config register isn't the normal 0x2102.
- why: 0x2142 boots without reading the startup-config (password recovery)
- fix: on {dev}: config-register 0x2102 / copy running-config startup-config

### PT1405: a boot image that isn't in flash (error)

A `boot system` line names a file flash doesn't have.
- why: the router can't boot that image
- fix: on {dev}: no {line}, or copy the image to flash

## PT07xx: OSPF

### PT0709: OSPF area differs across a cable (error)

Both ends of a cable run OSPF on it in different areas (reported even when the addresses are wrong too).
- why: once the addressing is fixed, the routers still won't become neighbours
- fix: put the link in one area on both routers' network statements

## PT10xx: hosts and gateways

### PT1009: a host mask that leaves no room for a neighbour (error)

A static host with a /30 or narrower mask, no gateway inside it, and nobody at the other address.
- why: a /30 holds two addresses; with nobody at the other one, the host can't reach its gateway or anyone else
- fix: on {host}: Desktop > IP Configuration, the LAN's mask (usually 255.255.255.0) and its gateway

### PT1008: a host in another subnet from the rest of its LAN (warning)

A static host's subnet differs from the subnet two or more other hosts on the same LAN share.
- why: the hosts around it agree on one subnet; this one has a different address or mask
- fix: on {host}: Desktop > IP Configuration: an address and mask in the LAN's subnet

## PT13xx: the network model (pings traced end to end)

### PT1301: a router with no route for traced pings (error)

Tracing a ping between two hosts, this router has no route to the destination.
- why: traced with IOS's rules from the config in the file, not run in Packet Tracer
- fix: on {src}: {proc} / {want}
- fix: give {dev} a route: a network statement or redistribution on the router that has it, or a static route

### PT1302: pings loop (error)

Two routers send the traffic back and forth.
- why: traced with IOS's rules from the config in the file
- fix: look at the static routes on the routers in the loop

### PT1303: a static route that leads nowhere (error)

A static route by exit interface sends traffic where nothing takes it.
- why: nothing on that segment is the destination or routes it on
- fix: on {dev}: no {line}, then a route via a router that can reach it

### PT1304: a host can't reach its gateway (error)

Nothing on the host's layer 2 segment has its gateway address.
- why: traced with IOS's rules from the config in the file
- fix: check the host's VLAN, the trunks on its path and the gateway interface

### PT1305: a segment that doesn't reach a host (error)

Two things in one subnet aren't on one layer 2 segment.
- why: traced with IOS's rules from the config in the file
- fix: check the VLANs and trunks between them
