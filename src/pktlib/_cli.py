"""pktlib command line.

pktlib decode  in.pkt  [out.xml]     .pkt -> Packet Tracer XML
pktlib encode  in.xml  out.pkt       XML -> .pkt
pktlib info    in.pkt                devices, ports in use, links, addresses
                                     (a .pka: its items and tests; --answers adds
                                     the values, then the answer network)
pktlib audit   in.pkt                what's wrong that can be seen in the file (exit 1 if anything)
pktlib audit --hardening in.pkt     the same, plus good practice a marker checks
                                     (a .pka: its answer network)
             --format pretty|plain|json   rustc-style (default), one line each, or JSON lines
             --color auto|always|never    colour on a terminal unless NO_COLOR is set
pktlib explain PT0303                what an audit code means and how to fix it
pktlib dump    in.pkt  [out.py]      .pkt -> a Python script that rebuilds it
"""

from __future__ import annotations

import argparse
import os
import sys
import textwrap
from pathlib import Path

from ._audit import audit
from ._codec import decode, encode
from ._codes import by_code
from ._diag import render_json, render_plain, render_pretty
from ._errors import PktError
from ._export import to_python
from ._model import Network, load
from .activity import Activity, activity_from_xml


def _can_print(text: str) -> bool:
    """Whether stdout can encode `text` (a Windows console is often cp1252, not UTF-8)."""
    try:
        text.encode(sys.stdout.encoding or "ascii")
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def _out(path: str | None, data: bytes | str) -> None:
    if path is None:
        text = data if isinstance(data, str) else data.decode("utf-8", "replace")
        try:
            sys.stdout.write(text)
        except UnicodeEncodeError:  # never stop on a character the console can't show
            sys.stdout.flush()
            enc = sys.stdout.encoding or "ascii"
            sys.stdout.buffer.write(text.encode(enc, "replace"))
            sys.stdout.flush()
    elif isinstance(data, str):
        Path(path).write_text(data, encoding="utf-8")
    else:
        Path(path).write_bytes(data)


def _open(path: str, *, strict: bool = True) -> Network | Activity:
    """A .pkt's network, or a .pka's activity (told apart by the XML, not the name)."""
    xml = decode(Path(path).read_bytes())
    if xml.lstrip().startswith(b"<PACKETTRACER5_ACTIVITY"):
        return activity_from_xml(xml)
    return Network.from_xml(xml, strict=strict)


def _edition(net: Network) -> str:
    return f"edition {net.edition}" if net.edition else "an edition pktlib doesn't know"


def _info(path: str, *, answers: bool = False) -> str:
    found = _open(path, strict=False)  # reading only: say what it is, whatever version
    if isinstance(found, Network):
        return f"Packet Tracer {found.version} ({_edition(found)})\n\n" + _network_info(found)
    act = found
    lines = [
        f"Packet Tracer activity {act.answer.version} ({_edition(act.answer)})",
        f"{len(act.items)} item(s), {len(act.tests)} connectivity test(s), {len(act.instructions)} instruction page(s)",
        "",
        "Items (start -> answer, points):" if answers else "Items (points):",
    ]
    for i in act.items:
        where = " > ".join(i.path)
        lines.append(f"  {where}: {i.initial!r} -> {i.expected!r}, {i.points}" if answers else f"  {where}, {i.points}")
    if act.tests:
        lines += ["", "Connectivity tests:"]
        lines += [f"  {t.source} -> {t.destination} ({'succeeds' if t.succeed else 'fails'})" for t in act.tests]
    if not answers:
        return "\n".join(lines) + "\n\nThe values and the answer network: pktlib info --answers\n"
    return "\n".join(lines) + "\n\nAnswer network:\n" + _network_info(act.answer)


def _network_info(net: Network) -> str:
    lines: list[str] = []
    for d in net.devices:
        x, y = d.xy
        lines.append(f"{d.name}  {d.kind} {d.model}  at {x:g},{y:g}")
        for p in d.ports.values():
            link = p.link
            if link is None and not p.ip:
                continue
            addr = f" {p.address}" if p.address else ""
            peer = ""
            if link is not None:
                other = link.other(p)
                peer = f"  -> {other.device.name}.{other.name} ({link.cable})"
            lines.append(f"  {p.name}{addr}{peer}")
        if not d.has_ios and d.gateway:
            lines.append(f"  gateway {d.gateway}")
    return "\n".join(lines) + "\n"


def _log(path: str) -> str:
    """The command log, one command a line: time, device, prompt and command, then what
    IOS made of it when that differs."""
    found = _open(path, strict=False)
    net = found.answer if isinstance(found, Activity) else found
    entries = net.command_log
    if not entries:
        return f"{path}: the command log is empty\n"
    width = max(len(e.device) for e in entries)
    lines = []
    for e in entries:
        when = "?" * 19 if e.time is None else f"{e.time:%Y-%m-%d %H:%M:%S}"
        line = f"{when}  {e.device:<{width}}  {e.prompt}{e.command}"
        if e.resolved and e.resolved != e.command:
            line += f"  ({e.resolved})"
        lines.append(line)
    return "\n".join(lines) + f"\n{len(entries)} command(s)\n"


def _colour(choice: str) -> bool:
    if choice == "always":
        return True
    if choice == "never" or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _audit_files(paths: list[str], *, hardening: bool = False, fmt: str = "pretty", color: str = "auto") -> int:
    """Audit each file; exit 1 if any has a problem or can't be read."""
    bad = 0
    for path in paths:
        try:
            try:
                opened = _open(path)
            except PktError as e:  # an older or odd file: read what can be read, and say so
                opened = _open(path, strict=False)
                print(f"pktlib: {path}: read leniently ({e})", file=sys.stderr)
            net = opened.answer if isinstance(opened, Activity) else opened
            if not net.edition:
                print(
                    f"pktlib: {path}: saved by Packet Tracer {net.version}, which pktlib wasn't tested on; "
                    "the audit reads it the same way",
                    file=sys.stderr,
                )
            found = audit(net, hardening=hardening)
        except PktError as e:
            print(f"pktlib: {path}: {e}", file=sys.stderr)
            bad += 1
            continue
        except OSError as e:
            print(f"pktlib: {path}: {e.strerror or e}", file=sys.stderr)
            bad += 1
            continue
        if isinstance(opened, Activity):
            path = f"{path} (its answer network)"
        if fmt == "json":
            _out(None, render_json(found, path))
        elif fmt == "plain":
            _out(None, render_plain(found, path))
        else:
            _out(None, render_pretty(found, path, colour=_colour(color), ascii_only=not _can_print("⇄")))
        bad += bool(found)
    if len(paths) > 1:
        _out(None, f"{len(paths) - bad} of {len(paths)} files clean\n")
    return 1 if bad else 0


def _explain(code: str) -> int:
    c = by_code(code)
    if c is None:
        print(f"pktlib: no audit code {code!r} (codes look like PT0303; see docs/audit-codes.md)", file=sys.stderr)
        return 1
    lines = [f"{c.code}: {c.title} ({c.severity}, {c.family})", "", textwrap.fill(c.explain, 88), ""]
    lines += [f"Why: {n}" for n in c.notes] + [f"Fix: {h}" for h in c.help]
    _out(None, "\n".join(lines) + "\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run the command line; returns the exit code."""
    ap = argparse.ArgumentParser(prog="pktlib", description="Work with Cisco Packet Tracer .pkt files.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, nargs in (("decode", "?"), ("dump", "?")):
        p = sub.add_parser(name)
        p.add_argument("src")
        p.add_argument("dst", nargs=nargs)
    p = sub.add_parser("encode")
    p.add_argument("src")
    p.add_argument("dst")
    p = sub.add_parser("info")
    p.add_argument("src")
    p.add_argument("--answers", action="store_true", help="a .pka: show each item's value and the answer network")
    p = sub.add_parser("audit")
    p.add_argument("src", nargs="+")
    p.add_argument(
        "--hardening",
        action="store_true",
        help="also good practice a marker checks (DTP, trunk ports, VTY SSH, RIP auto-summary)",
    )
    p.add_argument("--format", choices=("pretty", "plain", "json"), default="pretty", help="how to print findings")
    p.add_argument("--color", choices=("auto", "always", "never"), default="auto", help="colour (auto: on a terminal)")
    sub.add_parser("explain", help="what an audit code means and how to fix it").add_argument("src", metavar="CODE")
    sub.add_parser("log", help="list the commands typed in the file (Options > View Command Log)").add_argument("src")
    args = ap.parse_args(argv)

    try:
        if args.cmd == "decode":
            _out(args.dst, decode(Path(args.src).read_bytes()))
        elif args.cmd == "encode":
            xml = Path(args.src).read_bytes()
            Network.from_xml(xml, strict=False)  # refuse XML Packet Tracer couldn't open
            _out(args.dst, encode(xml))
        elif args.cmd == "info":
            _out(None, _info(args.src, answers=args.answers))
        elif args.cmd == "audit":
            return _audit_files(args.src, hardening=args.hardening, fmt=args.format, color=args.color)
        elif args.cmd == "explain":
            return _explain(args.src)
        elif args.cmd == "log":
            _out(None, _log(args.src))
        elif args.cmd == "dump":
            out = Path(args.dst).with_suffix(".pkt").name if args.dst else "out.pkt"
            _out(args.dst, to_python(load(args.src), out))
    except BrokenPipeError:  # `pktlib decode x.pkt | head`: the reader left, nothing to report
        sys.stderr.close()
        return 0
    except PktError as e:
        print(f"pktlib: {args.src}: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"pktlib: {e.filename or args.src}: {e.strerror or e}", file=sys.stderr)
        return 1
    except Exception as e:  # noqa: BLE001  a bug in pktlib: say so, without a wall of traceback
        print(
            f"pktlib: {args.src}: internal error ({type(e).__name__}: {e}). Please report it at "
            f"https://github.com/conor-sometimes/pktlib/issues",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
