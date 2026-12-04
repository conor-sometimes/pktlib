# Guide

Everything here is importable from `pktlib`. Each section starts with the common case.

## Files

```python
net = pktlib.new()  # a blank 8.2 workspace
net.save("lab.pkt")
net = pktlib.load("lab.pkt")  # any path or os.PathLike
```

- `pktlib.new(seed=None, edition="8.2")`: `seed` makes MACs and IDs repeatable, so the same
  script writes the same bytes.
- `pktlib.load(path, seed=None, strict=True)`: `strict=False` reads a file from a Packet
  Tracer newer than pktlib knows (see [editions](packet-tracer.md#editions)).
- `net.to_bytes()`, `net.to_xml()`, `Network.from_bytes(...)`, `Network.from_xml(...)`.
- `pktlib.decode(data)` / `pktlib.encode(xml)`: the file's raw XML.
- `net.version`, `net.edition`.

Options after the first argument are keyword-only throughout.

## Devices

```python
r1 = net.router("R1", "2911", at=(300, 200))
sw = net.switch("SW1")  # no at=: the next free spot on a grid
pc = net.pc("PC1", ip="10.0.0.5/24", gateway="10.0.0.1")
ap = net.add_device("AP1", "AccessPoint-PT-AC", at=(500, 200))
```

- Factories: `router`, `switch`, `multilayer`, `pc`, `laptop`, `server`, `printer`,
  `phone(name, power_adapter=False)`, and `add_device(name, model)` for any model.
  `pktlib.models()` lists them. Model names ignore case; a near miss gets a suggestion.
- A network is a collection of devices: `for d in net`, `len(net)`, `net["R1"]`,
  `"R1" in net`, `r1 in net`.
- `net.device(name_or_device)`, `net.remove_device(name_or_device)`. Anything that takes a
  device takes its name too.
- `d.name` (settable; checked like a new name), `d.kind`, `d.model`, `d.xy` (settable),
  `d.hostname`. The name is the label on the workspace; the IOS hostname is separate, so
  renaming a router doesn't change its prompt: `r.config("hostname NEW")` does.
- Two `Device` objects for the same device are equal, so they work in sets and as dict keys.
  The same goes for `Port` and `Link`.

## Ports and cables

```python
pc["fa0"].connect(sw["fa0/1"])  # IOS shorthand works everywhere
link = sw["fa0/1"].link
link.ports  # (Port PC1.FastEthernet0, Port SW1.FastEthernet0/1)
sw["fa0/1"].peer  # Port PC1.FastEthernet0
```

- A device is a collection of ports: `for p in d`, `len(d)`, `"fa0/1" in d`, `d["fa0/1"]`.
- `d.ports` is a read-only mapping of name to Port in IOS order, taking shorthand too.
- `p.connect(other, cable=None)` picks the cable Packet Tracer brings the link up on. Pass
  `cable=` (`"straight"`, `"cross"`, `"serial"`, `"coax"`, `"phone"`) to choose. On a serial
  cable, the port you call `connect` on is the DCE (clock) end.
- `p.disconnect()`, `p.link`, `p.peer`, `p.mac`, `p.module` (the card it's on).
- `net.links`; `link.ports`, `link.other(port)`, `link.cable`, `link.ends` and `link.dce`
  (names, as `End(device, port)`).
- `d.links`, `d.neighbors`.

## Addresses

One format everywhere: `"10.0.0.5/24"`, `"10.0.0.5 255.255.255.0"` or an
`ipaddress.IPv4Interface`.

```python
r1["g0/0"].address = "10.0.0.1/24"  # router: interface, ip address, no shutdown
pc.set_ip("10.0.0.5/24", "10.0.0.1")  # end device: address and gateway
pc.gateway = "10.0.0.254"
pc.dhcp = True  # IP Configuration > DHCP
```

- `p.address`, `p.ip`, `p.mask`, `p.up`.
- `d.set_ip(address, gateway="", port=None)` for end devices. A static address turns DHCP
  off. On a router, set the port's `address` instead.
- `d.use_dhcp(port=None)` for a port other than the first.

## IOS config

```python
r1.config("""
router ospf 1
 network 10.0.0.0 0.0.0.255 area 0
""")
sw.config(["vlan 10", " name SALES"]).config("interface fa0/1\n switchport access vlan 10")
```

`config()` takes the commands you would type after `configure terminal`, as one string or a
list of lines, and returns the device. Packet Tracer replays the saved config when it opens
the file, so pktlib writes it the way IOS saves it:

- commands merge into the existing blocks, in the order Packet Tracer needs;
- tabs count as one space of indent; `exit`, `end` and `conf t` are left out;
- `interface range` is expanded into one block per interface;
- `ip address 10.0.0.1/24` is refused (IOS wants a mask), as is a bad mask;
- on a switch, `vlan N` and `name` go into the VLAN database, `no vlan N` takes N out, and
  `switchport access vlan N` (shorthand too) creates N if it's missing.

Reading:

- `d.running_config` (list of lines), `d.interfaces` (name to `Interface(address, up)`,
  sub-interfaces and SVIs included).
- `p.mode`, `p.access_vlan`, `p.voice_vlan`, `p.setting("clock rate")`.
- `d.interface_config(name)`: an interface's other lines, keyed by the command without its
  value.
- `d.vlans` (number to name, read-only), `d.add_vlan(n, name=None)`, `d.remove_vlan(n)`.
- `d.vtp`: `Vtp(domain, password, mode, version)`. Set it with `vtp` lines in `config()`;
  Packet Tracer keeps VTP out of the running config when it saves, and `d.vtp` reads either.
- `d.licenses`, `d.enable_license("securityk9")`.
- `d.generate_rsa_key(1024)` (needs `ip domain-name`), `d.rsa_key` (`RsaKey(name, bits)`).
- `d.mkdir("ipsdir")` makes a folder in `flash:`, as the CLI's `mkdir` does (it's not config, so
  `config()` can't), and `d.flash_folders` lists them. `ip ips config location flash:ipsdir`
  needs the folder there.

## Hardware

```python
br = net.router("BR1", "1841")
br.add_module("WIC-2T")  # first free slot that takes it: Serial0/0/0, 0/0/1
```

- `d.slots`, `d.modules`, `d.free_slots(slot_type=None)`, `d.add_module(model, slot=None)`,
  `d.remove_module(slot)`, `pktlib.module_models()`.
- Only modules a model's Physical tab lists, only into a free slot of the right kind, never
  pulling a card with a cable in it. New router ports get the names Packet Tracer gives them.

## Drawings, ping checks, profile

- `net.rectangle(x1, y1, x2, y2, outline="red", fill=None)`, `net.ellipse(...)`,
  `net.note(text, at=)`, `net.around(*devices, shape="ellipse", label=None)`;
  `net.shapes`, `net.notes`. Colours are names (red, blue, green, ...) or `#rrggbb`.
- `net.ping(src, dst, ip=None, scenario=None)` adds a Simple PDU students click in Packet
  Tracer; `net.pdus` lists them as `Pdu(scenario, source, destination, ip)`.
- `net.profile = Profile("A Student", "a@example.com")` (Options > User Profile).
- `net.command_log` (Options > View Command Log): every command typed at a CLI, as
  `LogEntry(time, device, prompt, command, resolved)`; `d.command_log` is one device's.
  `d.log_command("show run", at=datetime(...), prompt=None, resolved=None)` adds one (prompt
  defaults to `R1#`, resolved to the command), `net.clear_command_log()` empties it. A new
  network's log is empty; times are written as Packet Tracer writes them, in the order added.
  `d.log_commands(["enable", "conf t", *lines, "end"], end=datetime.now(), gap=(30, 60))`
  logs a run with prompts that follow the CLI mode and a seeded gap between commands.

## Checking a network

```python
for problem in pktlib.audit(net):
    print(problem, problem.devices)
```

From a shell, `pktlib audit lab.pkt` prints each finding the way rustc prints an error:
its code, the config lines it rests on with carets under the bad token, why it matters and
what to type.

```text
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
```

Errors come first, then warnings, then notes (`--hardening`). `--format plain` prints one
line per finding, `--format json` one JSON object per line with every field. A finding grouped
under another (one cause seen on several links) still gets its own line: plain marks it
`[grouped under CODE: where]`, JSON sets `grouped_under` to the message it's grouped under
(null otherwise), and the pretty report shows it as an `also:` note. Colour is on
for a terminal unless `NO_COLOR` is set; `--color always|never` overrides it. `pktlib explain
PT0303` says more about a code, and [audit-codes.md](audit-codes.md) lists them all. Exit
codes are as before: 1 if anything was found.

A `Problem` is still its sentence (a `str`), with `code`, `severity` ("error", "warning" or
"note"), `heading`, `where`, `evidence` (device, line, caret span, label), `notes`, `help`
and `folded` (the findings grouped under it).
When one fault leaves a host without a working gateway (its router port has no address, is
shut, or is in another VLAN), the host's own gateway finding goes in as a note on that fault
instead of a line of its own.

`pktlib.audit(net)` returns a list of `Problem`s: each is the sentence it prints, plus
`.devices`. It covers duplicate MAC, IPv4 and IPv6 link-local addresses; PC gateways nobody
owns or outside the subnet; cabled router ports left shut; the two ends of a link in
different subnets; serial DCE ends with no clock rate; routers with several networks and no
routing; shared OSPF router-ids; router ports given their subnet's network or broadcast
address, or a subnet overlapping another port's; and config Packet Tracer drops on load or on a
reload, such as a VTY password under `security passwords min-length`. It reads the file
only, so still test in Packet Tracer.

It also compares what two devices say about the same thing and reports where they disagree:

- switching: a switch link that is a trunk at one end and access at the other (or access at
  both, in different VLANs); a native VLAN mismatch; a trunk's allowed list leaving out a VLAN
  used on both sides of it (only where that trunk is the one path between them); a host's
  access VLAN that isn't its gateway's dot1Q tag or SVI; a router's dot1Q sub-interfaces on
  an access port; a VTP client's VLAN missing from its server's database, or a transparent
  switch's from its own; VTP domain or password differing across a trunk between servers and
  clients; a dot1Q tag no switch behind the router has; a shut sub-interface hosts use as their
  gateway, or one on a port with no cable; a switch port cabled to a host and shut down; both
  ends of a switch link `dynamic auto`, or a `nonegotiate` trunk facing a dynamic port; BPDU
  guard on a port cabled to a switch; port security whose secure MACs leave no room for the
  host on the cable; `vtp mode` in the config text differing from the mode saved in the file.
- hosts: a host whose network (address and mask) isn't its gateway interface's, or whose
  access VLAN isn't the one its gateway's router port sits in.
- routing, between routers that share a subnet: RIP, OSPF or EIGRP on that link at one end
  only (a missing `network` line or a wrong wildcard); RIP version, OSPF area or EIGRP AS
  mismatch; `passive-interface` towards a neighbour; OSPF hello or dead timers, authentication
  type or keys that differ; an inbound ACL that doesn't permit the neighbour's routing packets.
  Serial links with a different encapsulation at each end (HDLC when not set). An ACL on a host
  LAN that permits ICMP echo but not echo-reply. On one router: a LAN with hosts that none
  of its protocols advertise (no `network` line, no `redistribute connected`, no other router's
  static route to it); redistribution between RIP, OSPF and EIGRP in one direction only; routes
  redistributed into RIP or EIGRP with no metric and no `default-metric`, or into RIP at 15
  hops or more; `redistribute ospf N` with no process N; a static route whose next hop is in
  none of the router's subnets, or that no device has, or a router that can only reach the
  network back through this one.

It then builds a model of the network from the config: layer 2 segments (trunks, DTP,
allowed lists, VLAN databases, VTP), what DHCP hands each client (pools, exclusions,
`ip helper-address`), and each router's routing table (connected, static with next hop or
exit interface, RIP, OSPF with areas, ABRs and stub areas, EIGRP, redistribution with its
metric and `subnets` rules, `default-information originate`). It traces a ping between every
pair of hosts both ways and reports where one stops, once per cause: a router with no route
(and, when another router has the route by a static route it doesn't share, which one), a
static route to a segment with no router to take it, a next hop nobody has, a loop. A stop
that a plain check already explains isn't reported again. Where the file uses something the
model doesn't follow (BGP, NAT, tunnels, virtual links, an EtherSwitch module, a home router)
it says nothing about the paths through it. DHCP: a pool whose network no interface is in, a
`default-router` outside the pool or that no device has, exclusions that leave nothing to
lease, clients on a segment with no pool or relay, a relay to a router with no pool, a static
host inside a pool. EtherChannel: LACP against PAgP, `on` against negotiation, passive/passive,
auto/auto, a member left out on one side, a member that differs from its Port-channel. Layer 3
switches: no `ip routing` while hosts use its SVIs as gateways, `ip address` on a switchport,
a routed port facing a trunk. Switches: an `ip default-gateway` outside the management subnet
or that no device has, a switch between two users of a VLAN that doesn't have it. OSPF: a
stub flag on one side of a link, area 0 in pieces. EIGRP: K-values that differ.

Faults a troubleshooting lab stacks on one link are each reported, whether or not the link
works yet: a copper cable of the wrong kind (the kind `connect()` picks, each seen coming up
in Packet Tracer; gigabit at both ends is left alone), a router port with no address facing
an addressed router port or hosts, a router link or host LAN its router's routing statements
leave out (shut or misaddressed too), RIP versions that differ across a cable, a host with no
gateway on a LAN with a router port, and a host in a VLAN no router serves.

Also physical and saved state: a powered-off device others depend on (sorted first), config
for a port whose module isn't fitted, a host with no network card or on a trunk port, and what
a reload would do: nothing saved, a startup-config that differs (listed by section), a fault
only the startup-config has ("After a reload: ..."), a config register other than 0x2102, a
`boot system` image missing from flash. Routing per router, whatever its links' state: a
`network` statement matching no interface, EIGRP AS across a cable, two routers with no
protocol in common, `default-information originate` with no default (or a default nobody
originates), redistribution into OSPF without `subnets`, RIP auto-summary over a classful
network that other networks split.

ACLs are read only for those two contradictions. An ACL that denies traffic on purpose (one
subnet kept from another) is policy the file can't judge, and isn't reported. A shut port with
no cable doesn't count for duplicate addresses or as a gateway.

Each message says what the file holds ("SW1.Fa0/1 (native 1) ... SW0.Fa0/1 (native 99)"), not
what Packet Tracer will do about it.

`pktlib.audit(net, hardening=True)` (`pktlib audit --hardening lab.pkt`) adds security
settings a marker checks that the network runs fine without: a trunk port still carrying a
`switchport access vlan`, any trunk port (shut down or not) without `switchport nonegotiate`,
and VTY lines on a device with an RSA key that don't say `transport input ssh`. These came
from a marked lab, not from Packet Tracer: they cost marks in a file whose pings and SSH
login all worked. It also lists `router rip` with `version 2` and no `no auto-summary` on a
router with a subnetted network: auto-summary only breaks routing when a major network is
split by another one, which the audit doesn't try to judge, but labs ask for it to be off.
With every network a whole class A, B or C network it changes nothing, and isn't listed.

Also: `net.duplicate_macs()`, `net.duplicate_link_locals()`,
`pktlib.refused(lines, model=None)` (config Packet Tracer drops; give the model,
such as `"2960-24TT"`, for its own rules), and
`pktlib.password_matches(stored, password)` for a `password 7 ...` or `secret 5 ...` line.

## Labs

```python
from pktlib.lab import Lab

lab = Lab("Router on a stick", seed=1)
... build the working network on lab.net ...
lab.check("Sales1 is in VLAN 10", lambda n: n["SW1"]["fa0/2"].access_vlan == 10)
lab.fault("Sales2 is in the wrong VLAN",
          brk=lambda n: n["SW1"].config("interface fa0/3\n switchport access vlan 20"),
          fixed=lambda n: n["SW1"]["fa0/3"].access_vlan == 10,
          find="`show vlan brief` on SW1")
lab.build("lab")                        # lab.pkt, lab_solution.pkt, lab_answers.md
for result in lab.grade("handed_in.pkt"):
    print(result.ok, result.name, result.why)
```

`build` writes nothing unless every check passes on the solution, every fault's `fixed`
check fails in the student file, and the audit reports exactly the faults marked
`audit_says=` (`audit=False` skips that part). A check fails when it returns something falsy
or hits a `PktError` (the student deleted a device); any other exception is a bug in the
check and is raised.

## Activities (.pka)

A `.pka` is a Packet Tracer activity: a starting network, an answer network, and a list of
items Packet Tracer compares between them. Students click Check Results and see a percentage
and which items are right. Make one from two networks:

```python
from pktlib.activity import diff_items, load_activity, make_activity


def lan(done):
    net = pktlib.new(seed=1)
    r1 = net.router("R1", "2911")
    pc = net.pc("PC1")
    r1["g0/0"].connect(pc["fa0"])
    if done:
        r1.config("hostname GW")
        r1["g0/0"].address = "10.0.0.1/24"
        pc.set_ip("10.0.0.10/24", gateway="10.0.0.1")
    return net


answer, start = lan(True), lan(False)
act = make_activity(
    answer,
    start,
    ["R1 > Host Name", "R1 > Ports > GigabitEthernet0/0 > IP Address", "PC1 > Default Gateway"],
    "Name the router GW, then address R1 and PC1.",
    tests=[("PC1", "R1")],  # a ping Check Results expects to succeed
)
act.save("lan.pka")

act = load_activity("lan.pka")
print(act.instructions)  # ['Name the router GW, then address R1 and PC1.']
for item, ok in act.score(start):  # grade any network, such as a handed-in .pkt
    print(ok, item)  # False R1 > Host Name = GW, ...
print(diff_items(answer, start))  # every item the two networks differ on
```

Items are paths in the Activity Wizard's tree, device first, as a string with `>` or a
tuple:

- `Host Name`, `Default Gateway` (end devices);
- `Ports > <port> > IP Address`, `Subnet Mask`, `Access VLAN`, `Port Mode`;
- `VLANS > VLAN <n> > VLAN Name`;
- `OSPF > Process ID <n> > Router ID`, `OSPF > Process ID <n> > Networks > Route<k>`;
- `Ports > <port> > Access-group In`, `Access-group Out`, `NAT Mode`;
- `ACL > <number or name>`: every line of the list, in order;
- `NAT > Inside Source List > NAT Source Setting <k>` and `NAT > Inside Source Static >
  NAT Source Setting <k>`, the k-th rule of each kind;
- `DHCP Server > Pools > Pool <name> > Network Address`, `Default Gateway`, `DNS server IP`,
  and `DHCP Server > Excluded Addresses > <first> <last>`;
- `Running Configuration > <line>`, or `> <block header> > <line in it>`, for anything else
  in the config: `("R1", "Running Configuration", "router ospf 1", "network 10.0.0.0
  0.0.0.255 area 0")`. Packet Tracer's wizard can't grade static routes, PAT's `overload` or
  whether a named access list exists, so grade those with config lines (`diff_items` does).

An item pktlib can't write yet, or one naming a device or port that isn't in both networks,
raises `PktError`. `tests=[(source, destination, should_succeed)]` become ping checks;
`should_succeed=False` passes only if the ping fails (an ACL lab).

A [lab](#labs) becomes an activity with `lab.build("lab", pka=True)`: it writes lab.pka next
to the other three files, grading every item the faults changed. Pass `pka=[items]` to choose
them, and `pka_tests=[...]` for pings. Opened in Packet Tracer 8.2, a student who fixes every
fault gets "You completed the activity".

## Back to code

`pktlib.to_python(net)` (or `pktlib dump`) writes a script that rebuilds the network.
Running it and exporting again gives the same script.

## Errors and warnings

```
PktError (a ValueError)         anything pktlib refuses
├── NotFound (also a KeyError)  no such device, port, slot, VLAN, licence, model, module
└── FileFormatError             not a .pkt pktlib can read: damaged, foreign or too new
    └── TagMismatch             the file's checksum is wrong
PktWarning (a UserWarning)      done, but Packet Tracer may not take it
```

- A wrong type (a port name that isn't a string, a VLAN number given as text) is a
  `TypeError`.
- A refused call leaves the network exactly as it was.
- Messages say what was wrong and what to do: `R1 has no port FastEthernet9/9 (has
  GigabitEthernet0/0, ...)`, `unknown model 'ISR4332' (did you mean ISR4331 or ISR4321?)`.
- `PktWarning` is raised for config Packet Tracer is known to drop on load, and for removing
  a VLAN ports still use.
- The command line prints `pktlib: FILE: message` and exits 1, never a traceback.
