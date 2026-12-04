"""Audit findings as compiler-style diagnostics: the config lines each one rests on, carets
under the bad token, why it matters and how to fix it. `annotate()` fills a Problem's
evidence from the network; `render()` prints a list of them like rustc does.

    error[PT0303]: native VLAN mismatch on a trunk
     --> SW7 Fa0/3 ⇄ SW2 Fa0/1
        |
    SW7 | interface FastEthernet0/3
        |  switchport trunk native vlan 99
        |                              ^^ native VLAN
    SW2 | interface FastEthernet0/1
        |  (no switchport trunk native vlan)
        |   ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ not set
        = note: untagged frames land in different VLANs at each end
        = help: on SW2: interface FastEthernet0/1 / switchport trunk native vlan 99
"""

from __future__ import annotations

import json
import re
import shutil
import textwrap
from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING, NamedTuple

from ._codes import Code, classify
from ._iosconfig import blocks

if TYPE_CHECKING:
    from ._audit import Problem
    from ._model import Network

SHORT = {
    "FastEthernet": "Fa",
    "GigabitEthernet": "Gi",
    "TenGigabitEthernet": "Te",
    "Serial": "Se",
    "Port-channel": "Po",
    "Ethernet": "Eth",
    "Loopback": "Lo",
}
PORT_RE = re.compile(
    r"(?<![\w-])(?P<dev>[^\s,()`:']+)\.(?P<port>(?:FastEthernet|GigabitEthernet|TenGigabitEthernet|Serial|Ethernet|Vlan"
    r"|Port-channel|Loopback)[0-9](?:[0-9/.]*[0-9])?)"
)
SEVERITY_ORDER = {"error": 0, "warning": 1, "note": 2}
FIRST = {"PT0208", "PT0209", "PT1006"}  # physical faults: everything behind them follows


class Evidence(NamedTuple):
    """One line a finding rests on: the device, the line as the config has it, the span
    (start, end) of the bad token in that line or None, and a short label for the carets."""

    device: str
    line: str
    span: tuple[int, int] | None = None
    label: str = ""


def short(port: str) -> str:
    for long, s in SHORT.items():
        if port.startswith(long) and port[len(long) : len(long) + 1].isdigit():
            return s + port[len(long) :]
    return port


class _Fill(dict[str, str]):
    def __missing__(self, key: str) -> str:
        return f"<{key}>"


def fill(template: str, groups: dict[str, str]) -> str:
    g = _Fill(groups)
    for k in list(groups):
        g[f"{k}_low"] = groups[k].lower()
    if "net" in groups:
        g["net_addr"] = groups["net"].split("/")[0]
    try:
        return template.format_map(g)
    except (ValueError, IndexError):
        return template


def where(code: Code, groups: dict[str, str], text: str, devices: Sequence[str]) -> str:
    del code
    if groups.get("dev2") and groups.get("port2"):
        return f"{groups['dev']} {short(groups['port'])} ⇄ {groups['dev2']} {short(groups['port2'])}"
    if groups.get("dev") and groups.get("port"):
        return f"{groups['dev']} {short(groups['port'])}"
    found = PORT_RE.findall(text)
    if len(found) >= 2:
        (a, ap), (b, bp) = found[0], found[1]
        return f"{a} {short(ap)} ⇄ {b} {short(bp)}"
    if found:
        return f"{found[0][0]} {short(found[0][1])}"
    if groups.get("dev"):
        return groups["dev"]
    return ", ".join(devices)


# ---------------------------------------------------------------- evidence


_WORD = re.compile(r"[\w./:-]+")
_DULL = {"interface", "switchport", "ip", "address", "no", "mode", "vlan", "trunk", "router", "network", "area"}


def _caret(line: str, text: str) -> tuple[int, int] | None:
    """The span of the last token of `line` that the finding's sentence also names."""
    said = set(_WORD.findall(text))
    best = None
    for m in _WORD.finditer(line):
        tok = m.group()
        if tok in said and tok.lower() not in _DULL:
            best = (m.start(), m.end())
    if best is None:
        body = line.lstrip()
        if body:
            best = (len(line) - len(body), len(line))
    return best


def annotate(net: Network, problems: Iterable[Problem]) -> None:
    """Fill each problem's evidence from the network's config."""
    configs: dict[str, list[tuple[str, list[str]]]] = {}
    for d in net.devices:
        if d.has_ios:
            configs[d.name] = blocks(d.running_config)
    for p in problems:
        p.evidence = _evidence(net, configs, p)


def _evidence(net: Network, configs: dict[str, list[tuple[str, list[str]]]], p: Problem) -> list[Evidence]:
    code, groups = p.code_entry, p.groups
    text = str(p)
    label = fill(code.label, groups)
    out: list[Evidence] = []
    shown: set[tuple[str, str]] = set()
    ports: list[tuple[str, str]] = []
    for d, pt in ((groups.get("dev"), groups.get("port")), (groups.get("dev2"), groups.get("port2"))):
        if d and pt:
            ports.append((d, pt))
    if not ports:
        ports = [(d, pt) for d, pt in PORT_RE.findall(text) if d in p.devices][:2]
    for i, (d, pt) in enumerate(ports):
        primary = i == 0
        if d not in configs:
            host = _host_line(net, d)
            if host:
                out.append(Evidence(d, host))
            continue
        body = next((b for h, b in configs[d] if h == f"interface {pt}"), None)
        if body is None or not code.keys:
            continue
        out.append(Evidence(d, f"interface {pt}"))
        shown.add((d, f"interface {pt}"))
        for key in code.keys:
            lines = [ln for ln in body if ln.startswith(key)]
            for ln in lines:
                full = " " + ln
                out.append(Evidence(d, full, _caret(full, text) if primary else None, label if primary else ""))
                shown.add((d, ln))
            if not lines and key in (
                "switchport trunk native vlan",
                "switchport access vlan",
                "clock rate",
                "ip address",
            ):
                ghost = f" (no {key})"
                out.append(Evidence(d, ghost, (2, len(ghost) - 1), "not set"))
    # VTP lives in the VLAN database, not the running config: show what the device has
    if code.code in ("PT0312", "PT0313", "PT0314"):
        field = {"PT0312": "domain", "PT0313": "password", "PT0314": "mode"}[code.code]
        for d in [groups.get("dev"), groups.get("dev2"), *p.devices]:
            if not d or any(e.device == d and e.line.startswith("vtp ") for e in out):
                continue
            try:
                vtp = net.device(d).vtp
            except Exception:  # noqa: BLE001  a name that isn't a device
                continue
            if vtp is None:
                continue
            value = getattr(vtp, field)
            line = f"vtp {field} {value}"
            out.append(Evidence(d, line, (len(line) - len(value), len(line)) if value else None, field))
    # quoted config lines (`ip route ...`, `redistribute ospf 1`, `line vty 0 4`), each shown
    # once, on the last device named that has it (a hint names its router last)
    for quoted in dict.fromkeys(re.findall(r"`([^`]+)`", text)):
        for d in reversed(p.devices):
            hit: tuple[str, str | None] | None = None
            for header, body in configs.get(d, []):
                if header == quoted or (not body and header.startswith(quoted + " ")):
                    hit = (header, None)
                    break
                inner = next((x for x in body if x == quoted or x.startswith(quoted + " ")), None)
                if inner is not None:
                    hit = (header, inner)
                    break
            if hit is None:
                continue
            header, line_ = hit
            if line_ is None:
                if (d, header) not in shown:
                    out.append(Evidence(d, header, (0, len(header)), label))
                    shown.add((d, header))
            elif (d, line_) not in shown:
                if (d, header) not in shown:
                    out.append(Evidence(d, header))
                    shown.add((d, header))
                out.append(Evidence(d, " " + line_, (1, len(line_) + 1), label))
                shown.add((d, line_))
            break
    if not out:
        for d in p.devices[:2]:
            host = _host_line(net, d)
            if host:
                out.append(Evidence(d, host))
    return _grouped(out)


def _grouped(ev: list[Evidence]) -> list[Evidence]:
    """Each device's lines together, devices in first-seen order."""
    order = list(dict.fromkeys(e.device for e in ev))
    return [e for d in order for e in ev if e.device == d]


def _host_line(net: Network, name: str) -> str:
    try:
        d = net.device(name)
    except Exception:  # noqa: BLE001  a name the sentence uses that isn't a device
        return ""
    if d.has_ios:
        return ""
    port = next((p for p in d if p.address), None)
    if d.dhcp:
        return "IP Configuration: DHCP"
    if port is None:
        return "IP Configuration: no address"
    gw = f", gateway {d.gateway}" if d.gateway else ", no gateway"
    return f"IP Configuration: {port.address}{gw}"


# ---------------------------------------------------------------- grouping


CONSEQUENCES = {"PT1001", "PT1002", "PT1304", "PT1305"}
# faults that leave a host without a working gateway: its own gateway finding becomes a note
CAUSES = {"PT0110", "PT0201", "PT0318", "PT0319", "PT1005"}


# one wrong host address shows up as all of these; the first one found, in this order, stands
# for the rest
HOST_ADDRESS = ("PT0104", "PT0107", "PT1003")
# one switch or router that differs from all its neighbours shows up once per link
PER_LINK = {"PT0303", "PT0312", "PT0313", "PT0315", "PT0601", "PT0701", "PT0702", "PT0801", "PT0802", "PT0803"}


def group(problems: list[Problem], hosts: set[str]) -> list[Problem]:
    """One finding per cause: a host's wrong address (a duplicate, a cable in two subnets, a
    gateway outside it) is one error with the rest grouped under it, and a device that
    disagrees with every neighbour on the same thing is one error, not one per link. Where a
    setting has a right value (RIP version 2) the routers with the wrong one are blamed, never
    picked by vote; elsewhere a vote counts only when it's clear-cut (the odd device's
    neighbours all agree with each other), or each link stands on its own."""
    gone: set[int] = set()
    for host in sorted(hosts):
        mine = [p for p in problems if p.code in HOST_ADDRESS and host in p.devices]
        if len(mine) < 2:
            continue
        mine.sort(key=lambda p: HOST_ADDRESS.index(p.code))
        root = mine[0]
        for p in mine[1:]:
            if id(p) not in gone:
                root.fold_in(p)
                gone.add(id(p))
    by_code: dict[str, list[Problem]] = {}
    for p in problems:
        if p.code in PER_LINK and id(p) not in gone:
            by_code.setdefault(p.code, []).append(p)
    for code, same in by_code.items():
        if code in KNOWN_GOOD:
            _blame_wrong_value(same, gone)
            continue
        if len(same) < 2:
            continue
        values = {id(p): v for p in same if (v := _link_values(p)) is not None}
        taken: set[int] = set()
        for odd in sorted({d for p in same for d in p.devices}):
            mine = [p for p in same if odd in p.devices and id(p) in values and id(p) not in taken]
            if len(mine) < 2:
                continue
            own = {values[id(p)][odd] for p in mine}
            theirs = {v for p in mine for d, v in values[id(p)].items() if d != odd}
            if len(own) != 1 or len(theirs) != 1 or own == theirs:
                continue
            root = mine[0]
            root.notes = [f"{odd} differs from all {len(mine)} of its neighbours here", *root.notes]
            for p in mine[1:]:
                root.fold_in(p)
                gone.add(id(p))
            taken.update(id(p) for p in mine)
    return [p for p in problems if id(p) not in gone]


# settings with a right value: the code, a pattern for "this device has the wrong one", and the fix
KNOWN_GOOD = {"PT0601": (re.compile(r"(?:^|[:,] )(\S+) runs version 1\b"), "router rip / version 2", "RIP version 1")}


def _blame_wrong_value(same: list[Problem], gone: set[int]) -> None:
    """The routers with the wrong value are the culprits, however many neighbours share it:
    one finding names them all, the per-link ones grouped under it."""
    code = same[0].code
    pattern, fix, wrong = KNOWN_GOOD[code]
    culprits = sorted({m.group(1) for p in same for m in pattern.finditer(str(p))})
    if not culprits:
        return
    root = same[0]
    root.devices = tuple(culprits)
    root.help = [f"on {', '.join(culprits)}: {fix}"]
    if len(same) > 1:
        verb = "runs" if len(culprits) == 1 else "run"
        root.notes = [f"{', '.join(culprits)} {verb} {wrong}: the fault is there, not on its neighbours", *root.notes]
    for p in same[1:]:
        root.fold_in(p)
        gone.add(id(p))


_VALUE = re.compile(r"'([^']*)'|(\d+)")


def _link_values(p: Problem) -> dict[str, tuple[str, ...]] | None:
    """Each end's value from a per-link sentence ("A runs AS 10, B AS 20"), or None when the
    sentence doesn't give one per end."""
    g = p.groups
    a, b = g.get("dev"), g.get("dev2")
    if not a or not b or a == b:
        return None
    if "na" in g and "nb" in g:
        return {a: (g["na"],), b: (g["nb"],)}
    if ": " not in str(p):
        return None
    pieces = str(p).split(": ", 1)[1].split(", ")
    if len(pieces) < 2 or not pieces[0].startswith(a + " ") or not pieces[1].startswith(b + " "):
        return None
    va, vb = (tuple(x or y for x, y in _VALUE.findall(pc[len(n) :])) for pc, n in ((pieces[0], a), (pieces[1], b)))
    if not va or not vb:
        return None
    return {a: va, b: vb}


def fold(problems: list[Problem]) -> list[Problem]:
    """Report a cause once: a host's gateway or reachability finding that follows from a
    fault on the same host's router port is grouped under that fault."""
    roots = [p for p in problems if p.code in CAUSES]
    kept = []
    for p in problems:
        if p.code in CONSEQUENCES:
            host = p.groups.get("host") or (p.devices[0] if p.devices else "")
            root = next((r for r in roots if host and host in r.devices and r is not p), None)
            if root is not None:
                root.fold_in(p)
                continue
        kept.append(p)
    return kept


# ---------------------------------------------------------------- rendering


_COLOURS = {"error": "1;31", "warning": "1;33", "note": "1;36", "help": "1;32", "blue": "1;34", "bold": "1"}


def _paint(on: object, what: str, s: str) -> str:
    return f"\x1b[{_COLOURS[what]}m{s}\x1b[0m" if on and s else s


def width() -> int:
    return max(60, shutil.get_terminal_size((100, 24)).columns)


_ASCII = {"\u21c4": "<->", "\u2192": "->"}  # the link arrow, an arrow


def to_ascii(text: str) -> str:
    """ASCII stand-ins for the few non-ASCII characters the report uses; anything else
    (a device name in another script) becomes '?'."""
    for k, v in _ASCII.items():
        text = text.replace(k, v)
    return text.encode("ascii", "replace").decode("ascii")


def render_pretty(
    problems: Sequence[Problem], path: str, *, colour: bool = False, cols: int | None = None, ascii_only: bool = False
) -> str:
    out = _render_pretty(problems, path, colour=colour, cols=cols)
    return to_ascii(out) if ascii_only else out


def _render_pretty(problems: Sequence[Problem], path: str, *, colour: bool, cols: int | None) -> str:
    cols = cols or width()
    blocks_: list[str] = []
    for p in sorted(problems, key=lambda p: (SEVERITY_ORDER[p.severity], p.code not in FIRST)):
        lines: list[str] = []
        head = f"{p.severity}[{p.code}]"
        lines.append(f"{_paint(colour, p.severity, head)}{_paint(colour, 'bold', ': ' + p.heading)}")
        gut = max([len(e.device) for e in p.evidence] + [1])
        pad = " " * gut
        bar = _paint(colour, "blue", "|")
        lines.append(f"{pad}{_paint(colour, 'blue', '-->')} {p.where}")
        if p.evidence:
            lines.append(f"{pad} {bar}")
            last = None
            for e in p.evidence:
                name = e.device if e.device != last else ""
                last = e.device
                lines.append(f"{_paint(colour, 'blue', name.rjust(gut))} {bar} {e.line}")
                if e.span is not None:
                    a, b = e.span
                    marks = " " * a + "^" * max(1, b - a)
                    lab = f" {e.label}" if e.label else ""
                    lines.append(f"{pad} {bar} {_paint(colour, p.severity, marks + lab)}")
        for n in [str(p), *p.notes]:
            lines += _wrap(f"{pad} = {_paint(colour, 'bold', 'note')}: {n}", cols, gut + 9, raw_len=gut + 9 + len(n))
        for h in p.help:
            lines += _wrap(f"{pad} = {_paint(colour, 'help', 'help')}: {h}", cols, gut + 9, raw_len=gut + 9 + len(h))
        blocks_.append("\n".join(lines))
    errors = sum(p.severity == "error" for p in problems)
    warnings = sum(p.severity == "warning" for p in problems)
    notes = sum(p.severity == "note" for p in problems)
    if not problems:
        return f"{_paint(colour, 'help', 'ok')}: {path}: nothing found\n"
    parts = [f"{errors} error{'s' * (errors != 1)}", f"{warnings} warning{'s' * (warnings != 1)}"]
    if notes:
        parts.append(f"{notes} note{'s' * (notes != 1)}")
    worst = "error" if errors else "warning" if warnings else "note"
    summary = f"{_paint(colour, worst, worst)}: {', '.join(parts)} in {path}"
    return "\n\n".join(blocks_) + "\n\n" + summary + "\n"


def _wrap(s: str, cols: int, indent: int, *, raw_len: int) -> list[str]:
    """Wrap a line to the terminal (colour codes left alone when it fits)."""
    if raw_len <= cols or "\x1b" in s:
        return [s]
    return textwrap.wrap(s, cols, subsequent_indent=" " * indent, break_on_hyphens=False) or [s]


def render_plain(problems: Sequence[Problem], path: str) -> str:
    """One line per finding; a finding grouped under another gets its own line too, marked
    with the one it's grouped under, so every fault is listed."""
    if not problems:
        return to_ascii(f"{path}: nothing found\n")
    lines = []
    for p in problems:
        lines.append(f"  x {p}\n")
        lines.extend(f"  x {f} [grouped under {p.code}: {p.where}]\n" for f in p.folded)
    extra = sum(len(p.folded) for p in problems)
    tail = f" ({len(problems)} after grouping)" if extra else ""
    return to_ascii(f"{''.join(lines)}{len(problems) + extra} problem(s) in {path}{tail}\n")


def render_json(problems: Sequence[Problem], path: str) -> str:
    """One object per finding, grouped ones included: each carries `grouped_under`, the
    message of the finding it's grouped under (null for a finding that stands on its own)."""
    out = []
    for p in problems:
        out.append(p.as_dict() | {"file": path, "grouped_under": None})
        out.extend(f.as_dict() | {"file": path, "grouped_under": str(p)} for f in p.folded)
    return "".join(json.dumps(o) + "\n" for o in out)  # escaped: any console


__all__ = ["CONSEQUENCES", "Evidence", "annotate", "classify", "fold", "render_json", "render_plain", "render_pretty"]
