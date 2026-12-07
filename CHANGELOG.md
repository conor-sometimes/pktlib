# Changelog

## Unreleased

### Added

- Hardening note PT1205: a trunk on a port with no cable (an unused port should be an access
  port, shut down). From NRS CA2 (ATU, Dec 2026): "SW7 Gi0/2 configured as trunk".
- Fifth round of audit checks, from troubleshooting labs:
  - a powered-off device others depend on (reported first)
  - config for a port whose module isn't fitted
  - a host with no network card, a host on a trunk port, a host left in VLAN 1
  - a `network` statement that matches no interface
  - EIGRP AS across a cable whatever its addressing
  - two routers with no routing protocol in common
  - a default kept to one router; `default-information originate` with no default is a
    hardening note (it sends nothing), named as the cause when no router has a default
  - redistribution into OSPF without `subnets`
  - a switch's management SVI shut
  - RIP auto-summary over a split classful network
  - DHCP clients in a VLAN no router serves
  - the shut uplink or pruned trunk that cuts a host off
- Sixth round of audit checks, for faults stacked labs hide behind others:
  - a host on a VLAN 1 port whose address is another VLAN's subnet (PT0327), said whatever else
    is wrong on its segment
  - a host mask (/30 or narrower) that leaves no one to talk to (PT1009)
  - a host with IP settings but no cable (PT1010)
  - a router with no serial card whose routing points at another router's uncabled serial port
    (PT0210)
  - `eigrp stub` on a router other EIGRP routers reach the network through (PT0804); a
    dual-homed branch stub is left alone
  - both ends of a serial link on one mask wider than /30 where the other serial links are /30
    (PT0111)
  - an OSPF area mismatch where one end of the cable has no address in the link's subnet yet
- RIP auto-summary over a split network names every router lacking `no auto-summary`, version 1
  or 2; a version 1 router with `no auto-summary` is left to the version mismatch unless every
  router runs version 1.
- One finding per cause: a host's wrong address (a duplicate, a cable in two subnets, a gateway
  outside it) is one error with the rest as notes; a device that differs from every neighbour
  (VTP domain, native VLAN, K-values, ...) is one error, not one per link; routers missing a
  route for one reason are one finding. VTP findings show the VTP settings as evidence.
  Where a setting has a right value (RIP version 2) the routers with the wrong one are blamed
  and named in the help, never picked by a vote; elsewhere the odd one out is picked only when
  its neighbours agree with each other, or each link stands on its own. Grouped findings stay
  in `Problem.folded`, and `--format plain` and `--format json` list each of them too (plain
  marks it `[grouped under CODE: where]`, JSON gives `grouped_under`), so no fault is lost.
- RIP version 1 over a split classful network is its own finding (PT0604, "always summarises
  at the classful boundary", help `version 2`), not "no `no auto-summary`". A network counts as
  split only when the cabling joins its pieces through other networks (whatever those links'
  addressing or state); routers sharing a subnet of
  it are one piece whatever their masks or `network` statements say.
- The cable-level EIGRP AS finding (PT0803) no longer repeats PT0801 on a link both ends
  already cover.
- A host whose subnet differs from the other hosts on its LAN; OSPF area across a cable even
  when the addresses are broken.
- Saved config: a configured device with nothing saved, a startup-config that differs from the
  running-config, a fault that only the startup-config has ("After a reload: ..."), a config
  register other than 0x2102, a `boot system` image that isn't in flash.
  These run on files saved by Packet Tracer 8.2 only: older releases may store the saved config
  differently, and that has not been checked.

- `pktlib audit` prints findings like rustc: `error[PT0303]: title`, the location, the config
  lines with carets under the bad token, `= note:` and `= help:` lines, errors first, and a
  summary line. Colour on a terminal (`--color auto|always|never`, `NO_COLOR`);
  `--format plain` (one line each, as before) and `--format json` (JSON lines).
  `pktlib explain CODE`, and docs/audit-codes.md generated from the same table.
- `Problem` gains `code`, `severity`, `heading`, `where`, `evidence`, `notes`, `help` and
  `as_dict()`; it is still the sentence it was. A host's gateway finding that follows from a
  fault on its router port is folded into that fault as a note.

- `audit()` compares what two devices say about the same thing. Switching: trunk against
  access (or access in two VLANs) on a switch link, native VLAN mismatch, an allowed list
  leaving out a VLAN used beyond the trunk, a host's access VLAN against its gateway's dot1Q
  tag, dot1Q sub-interfaces cabled to an access port, a VTP client's VLAN missing from the
  server, VTP domain or password mismatch across a trunk, a dot1Q tag no switch has, a shut
  sub-interface used as a gateway. Hosts: a mask that puts the host in a different network
  from its gateway interface. Routing: RIP, OSPF or EIGRP covering a shared link at one end
  only, RIP version, OSPF area and EIGRP AS mismatch, `passive-interface` towards a
  neighbour, a LAN with hosts nothing advertises, one-way redistribution, redistribution into
  RIP or EIGRP with no metric, a static route's next hop off every connected subnet. A planted
  fault test on two lab networks went from 5 of 28 faults noticed to 25.
- Second round, from six harder troubleshooting files (28 of 30 faults now noticed, none of
  their 12 red herrings): DTP that can't make a trunk (auto on both ends, `nonegotiate` facing
  a dynamic port), BPDU guard facing a switch, port security for a MAC that isn't the host's,
  a sub-interface on an uncabled port, `vtp mode` text against the saved mode, a host's VLAN
  against its gateway port's access VLAN, serial encapsulation mismatch, OSPF timer and
  authentication mismatch, an inbound ACL that drops a neighbour's RIP, OSPF or EIGRP, an ACL
  passing echo but not echo-reply, `redistribute` from a missing process, RIP seed metric 15
  or more, a static next hop no device has, and a static route pointing back.
- Third round: a model of the control plane (`_netsim`). Layer 2 segments, DHCP leases,
  routing tables (connected, static, RIP, OSPF areas, EIGRP, redistribution) and a ping trace
  between every pair of hosts, reported once per cause and only when no plain check explains
  it. Plus DHCP pool checks, EtherChannel checks, a router tag on the switches' native VLAN, a
  transit switch missing a VLAN, layer 3 switch checks, switch management default gateways,
  OSPF stub flag and backbone in pieces, EIGRP K-values. A troubleshooting set built on two
  new networks: 19 of 19 faults noticed in the three files the checks could be compared with.
- Fourth round, for stacked faults: a copper cable of the wrong kind, a router port with no
  address facing an addressed port or hosts, routing statements judged cable by cable (so a
  missing `network` line shows even when the link's addressing is broken too), RIP versions
  across a cable, a host with no gateway on a router's LAN, a host in a VLAN no router serves.
- Files from Packet Tracer 5.3 name a PC's port "FastEthernet" in the cable record: it now
  resolves to the device's only FastEthernet port. `audit()` reports a cable it can't follow
  instead of stopping. `pktlib audit` reads a file leniently if a strict read fails, and says
  when the file comes from a release pktlib wasn't tested on.
- `audit(net, hardening=True)` also lists RIP version 2 with auto-summary left on, on a router
  with a subnetted network.

### Changed

- `examples/recipes/bulk_pcs.py` gives every switch every VLAN: SW1 had no VLAN 30, so the
  staff PCs on SW2 couldn't reach their gateway. `redistribution.py`'s unadvertised LAB LAN
  is now reported (on purpose; a test pins it).
- `Port.mode` returns two-word modes (`"dynamic auto"`, `"dynamic desirable"`) instead of None.
- A shut router port with no cable no longer counts in "is on more than one port": it never
  uses its address.
- A switch port cabled to a host and shut down is now "cabled but shut down", as router ports
  were. Switch-to-switch ports are still left alone (a shut one can break a loop on purpose).
- `examples/labs/fault_lab.py` and `examples/recipes/grade_folder.py` mark the wrong-VLAN
  fault `audit_says=`, since the audit now sees it. `vlans_trunks.py` and `port_security.py`
  each break one thing on purpose, and the audit now reports it (tests pin that it's the only
  finding).

## 0.3.0 (1 Dec 2026)

### Added

- `audit(net, hardening=True)` and `pktlib audit --hardening`: security settings a marker
  checks that the network works without. A trunk port still carrying `switchport access vlan`,
  a trunk port (shut down too) without `switchport nonegotiate`, and VTY lines on a device
  with an RSA key and no `transport input ssh`. From a marked lab (1 Dec 2026), not from
  Packet Tracer.
- `d.log_commands(commands, end=datetime.now())` logs a run of commands as typed at that
  device: each prompt follows the mode IOS is in (`R1>`, `R1#`, `R1(config)#`,
  `R1(config-if)#`, ...), and the gap between commands is 30 to 60 whole seconds from the
  network's seeded random numbers (or a fixed `gap=`). `start=` counts forward instead.
- `d.mkdir("ipsdir")` makes a folder in `flash:`, and `d.flash_folders` lists them.
  `ip ips config location flash:ipsdir` needs the folder, and no config line makes it.
  `to_python()` carries folders across.
- A console, aux or VTY password shorter than `security passwords min-length` gives a
  `PktWarning` from `config()` and shows in `refused()` and `audit()`: Packet Tracer drops it
  on a reload. `password 7` is measured decoded. On a 2960, which has no `security passwords`
  command, the min-length line itself is reported instead.
- The command log (Options > View Command Log): `net.command_log` and `d.command_log` read it
  as `LogEntry` (time, device, prompt, command, resolved); `d.log_command(...)` and
  `net.log_command(...)` add an entry at a time you give; `net.clear_command_log()` empties it.
  `pktlib log lab.pkt` prints it.
- `d.vtp` reads a switch's VTP as `Vtp(domain, password, mode, version)`: from the `vtp`
  lines pktlib writes, or from `<VTP>` in a file Packet Tracer saved, which keeps VTP out of
  the running config (#8). `vtp` lines are no longer activity items for the same reason.
  `config()` also writes `vtp mode`, `domain`, `password` and `version` into `<VTP>`: Packet
  Tracer ignores a `vtp mode` line in a file (a `vtp mode client` switch came up a Server), and
  saves the mode as 0 server, 1 client, 2 transparent. `d.vtp` reads the mode from `<VTP>`.

### Fixed

- Device names can have spaces and `. ( ) # / &`, as Packet Tracer's Display Name does
  (#11): `net.switch("Switch 7")`. The hostname a new device gets swaps what IOS might refuse
  for `-` (`hostname Switch-7`), since `hostname Switch 7` is refused.
- `diff_items()` (so `Lab.build(pka=True)`) grades router sub-interfaces (#9), and `switchport mode access` on a port the start leaves unset
  (#10). Interface lines are left out only when a Ports item that differs already grades them.
  `no shutdown` is never an item: IOS doesn't print it, so Check Results can't grade it.
- A second `vtp password` replaces the first instead of adding another line (#8).

## 0.2.2 (29 Oct 2026)

### Added

- Activities grade ACLs, access groups, NAT and DHCP: `ACL > 110`, `Ports > <port> >
  Access-group In` / `Out` / `NAT Mode`, `NAT > Inside Source Static > NAT Source Setting 1`,
  `DHCP Server > Pools > Pool LAN > Default Gateway`, `DHCP Server > Excluded Addresses > ...`.
  `score()` reads them, `make_activity()` writes them as Packet Tracer's wizard does, and
  `diff_items()` (so `Lab.build(pka=True)`) picks them, keeping config lines for what the
  wizard can't grade (static routes, PAT's `overload`).
- `net.note(text, html=True)` writes markup on purpose; `Note.html` is the stored text.
- `pktlib info` and `pktlib audit` read a `.pka`: info lists its items and tests
  (`--answers` adds each item's value and the answer network); audit checks the answer
  network.
- README: Legal and ethical use, and Related projects.
- A loaded file is saved at the zlib level it was compressed at (Packet Tracer's is 9), and
  `pktlib.decode()` then `encode()` gives a file Packet Tracer saved back byte for byte.
- pktlib refuses what Packet Tracer 8.2 drops without a word (seen in round 1 of the checks):
  a VLAN name already in use (one `name` for a VLAN range counts), a cable between two
  ports of one device, `config()` on a 7960 phone, and `set_ip()` on a Bluetooth port
  raise `PktError`; `no switchport` or `ip address` on a 2960's port, `default-information
  originate always` under `ipv6 router ospf` and `include-connected` under `ipv6 router
  eigrp` give a `PktWarning`, and `audit()` flags them. `refused(lines, model)` takes the
  device model for the 2960 rule.

### Fixed

- `net.note()` text shows as written: Packet Tracer renders notes as HTML, so `<n>` in
  `100.64.<n>.0/30` vanished. `&`, `<` and `>` are now escaped (two showcase notes had it).
- A loaded activity's `initial` reads the start network where the wizard left the value
  out (an ACL or pool the start hasn't got).
- `scripts/make_templates.py` no longer deletes the activity template.
- Two stress networks wrote what Packet Tracer drops: sw02 named every VLAN of a range the
  same, and rt05 kept the two IPv6 routing lines above.
- Static routes in `make_activity()` are refused with the reason (the wizard can't grade
  them), not as an unknown item.

## 0.2.1 (27 Oct 2026)

0.2.0 was withdrawn from PyPI; install 0.2.1 instead.

### Fixed

- A new `1841+WIC-2T` starts with every port in Packet Tracer's unconfigured state (powered
  off, no address, clock rate 2000000), as the other models do. The template carried a
  configured router's port state, overridden by the config Packet Tracer replays on open.
- `audit()` reports a PC address that isn't IPv4 (a damaged file) instead of crashing.

## 0.2.0 (27 Oct 2026)

An API pass after a review of how Pythonic pktlib is, and an audit of its error handling,
then Packet Tracer activities (.pka) and the fixes from a day of checks in Packet Tracer. Many
calls changed; files pktlib writes changed only where Fixed says (a golden-output test holds
every example and stress network to the same bytes).

### Changed (breaking)

- `config()` takes a string or a list of lines and returns the device; `configure()` is gone.
- `set_ip(address, gateway="", *, port=None)`: the address is `"10.0.0.5/24"`,
  `"10.0.0.5 255.255.255.0"` or an `IPv4Interface`, the same as `pc(ip=)` and
  `port.address`. It used to be `set_ip(ip, prefix_or_mask=24, gateway, port)`. On a router,
  set the port's `address` instead.
- `net.profile` is a `Profile(name, email, info)` and settable; `set_profile()` is gone.
- Options are keyword-only: `at=`, `seed=`, `edition=`, `strict=`, `verify=`,
  `verified_only=`, `power_adapter=`.
- A device added without `at=` goes in the next cell of a grid, not on top of the last one.
- Exceptions: `NotFound` (a `KeyError` too) for failed lookups, `FileFormatError` for files
  pktlib can't read, `TagMismatch` under it. Wrong argument types raise `TypeError`.
- `examples/audit.py` is now `pktlib.audit()` and `pktlib audit FILE`. `Lab` runs the audit
  itself (`build(stem, audit=False)` to skip), and `Lab.grade()` returns
  `Result(name, ok, why)`.
- A `Lab` check that raises anything other than a `PktError` is a bug in the check and is
  raised; it used to mark every student FAIL.
- `config()` leaves out `exit`, `end` and `conf t`, treats tabs as indent, refuses
  `ip address a/len` and bad masks, and `no vlan N` removes VLAN N.

- Everything public is importable from `pktlib` (and `pktlib.lab`); the other modules are
  private (`pktlib._model`, ...) and may change. Public classes report themselves as
  `pktlib.X`.
- `config()` refuses `interface X` for a physical port the device doesn't have, and a block
  header with nothing after it; a command already in the config isn't added again.
- `remove_module()` refuses to pull a card when that would rename other ports.
- Port-channel blocks are written in number order.
- The audit no longer asks for a default gateway when there's no router in the PC's subnet
  (switch-only labs).

### Added

- Networks, devices and ports are containers: `for d in net`, `net["R1"]`, `len(net)`,
  `"fa0/1" in r1`, `for p in r1`. `Device`, `Port` and `Link` compare equal by identity and
  hash, so they work in sets and as keys.
- Anything that names a device takes the `Device` too.
- `d.ports` is a read-only mapping that takes IOS shorthand; `d.vlans` and `d.licenses` are
  read-only.
- `link.ports`, `link.other(port)`, `port.peer`, `d.links`, `d.neighbors`.
- `port.mode`, `port.access_vlan`, `port.voice_vlan`, `port.setting(command)`.
- Named records: `Interface`, `Pdu`, `RsaKey`, `End`, `Profile`; readable reprs for
  `Network`, `Ports`, `Shape` and `Note`.
- Settable `d.gateway` and `d.dhcp`.
- `pktlib audit` takes several files and says how many are clean.
- `pktlib.refused(lines)`, `pktlib.password_matches(stored, password)`, and `Lab`, `Result`,
  `Fault` at the top level.
- `CITATION.cff`, for citing pktlib in teaching or research.
- `PktWarning` for config Packet Tracer is known to drop and for removing a VLAN in use.
- `pktlib.Cable` and other `Literal` types; the type hints are checked (ty) and true.
- `pktlib.activity`: Packet Tracer activities (.pka). `load_activity()` reads one (its
  initial and answer networks, instructions and assessment items) and `score()` checks a
  network against the items. `make_activity(answer, initial, items, instructions)` writes a
  new one that Packet Tracer opens and grades with Check Results. Items: host names, default
  gateways, port addresses and masks, access VLANs and port modes, VLAN names, OSPF router IDs
  and network statements, and running-config lines; plus connectivity tests (pings that
  should succeed or fail). `diff_items(answer, start)` lists the items that tell two networks
  apart.
- `Lab.build(stem, pka=True)` also writes STEM.pka: students start from the student file and
  Check Results grades them against the solution on everything the faults changed (or on
  `pka=[items]`), with `pka_tests` as connectivity tests.
- The audit flags a router port given its subnet's network or broadcast address; Packet
  Tracer drops either and the port ends up with no address.

### Fixed

- Wrong types (a VLAN name given as an int, say) got into the XML and made every later save
  fail. They are refused before anything is written.
- Refused calls no longer leave half-done changes: `pc()` with a bad address, a bad VLAN in
  the middle of `config()`, `around()` with a bad label, a bad `at=`.
- Renaming a device to a taken or invalid name was accepted.
- `"fa0/1" in device` raised; `device in net` was always False.
- An ` exit` line in a block put later lines in global config on replay.
- Shorthand like `sw acc vlan 30` didn't create the VLAN.
- A static address after DHCP left both on.
- Damaged files raised `ValueError`, `IndexError` or `ParseError`; they raise
  `FileFormatError` naming what is wrong. The command line names the file and never shows a
  traceback.
- Coordinates of a million or more were written with an exponent.

- `to_python` left out fitted cards, and exported a model's default config blocks whole, so
  replaying them repeated their lines. Every model, with every card it takes, now
  round-trips. It also dropped ping checks, the user profile, VLAN databases, DHCP on end
  devices, a shut switch port, and settings like `spanning-tree mode rapid-pvst` and
  `no ip cef`; every example now rebuilds with all of them (a test exports all 50).
- The audit took a home router's LAN address (a Linksys's 192.168.0.1) for nobody's.
- `Lab.grade()` labels a fault's check `fault: <name>` (it said `fixed:`).
- A 2620XM or 2621XM's onboard WIC serials are Serial0/0 to 0/3, as Packet Tracer names
  them; pktlib wrote Serial0/0/0, and a cable to that made Packet Tracer refuse the file.
- A Hub-PT's ports are named after their card's slot (FastEthernet0, 1, 3 with slot 2
  empty), as Packet Tracer names them; pktlib counted, so pulling a middle card was refused.
- The CCNA ipv6 example gave R3 its /30's broadcast address, so two of its pings failed; the
  fault lab's Tech1 ping stayed on its own subnet, so it couldn't show the gateway fault.

### Development

- `just check` (ruff, ty, tests), `just soak` (random networks through the whole API),
  GitHub Actions on Linux and Windows, Python 3.10 and 3.14.
- Tests: golden output for every example and stress network; a Hypothesis state machine;
  the code in the docs runs.

## 0.1.0

First version.
