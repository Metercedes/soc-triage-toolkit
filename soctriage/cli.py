"""Command line entry point.

soctriage email MESSAGE.eml                analyse a reported message
soctriage email MESSAGE.eml --json         same, as JSON
soctriage ioc NOTES.txt                    extract and normalise indicators
soctriage ioc NOTES.txt --defang           emit them defanged
soctriage timeline MESSAGE.eml             delivery hops in time order
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from soctriage.email_analysis import analyse_file
from soctriage.indicators import defang, extract, group_by_type, ip_scope
from soctriage.report import timeline, to_dict, to_markdown


def cmd_email(args: argparse.Namespace) -> int:
    report = analyse_file(args.path)
    if args.json:
        print(json.dumps(to_dict(report), indent=2, default=str))
    else:
        output = to_markdown(report)
        if args.output:
            args.output.write_text(output, encoding="utf-8")
            print(f"wrote {args.output}")
        else:
            print(output, end="")
    return 0


def cmd_ioc(args: argparse.Namespace) -> int:
    indicators = extract(args.path.read_text(encoding="utf-8", errors="replace"))
    if args.json:
        print(
            json.dumps(
                {
                    "count": len(indicators),
                    "indicators": [
                        {
                            "type": i.type.value,
                            "value": i.value,
                            "defanged": defang(i.value),
                            "scope": (s.value if (s := ip_scope(i.value)) else None)
                            if i.type.value.startswith("ipv")
                            else None,
                        }
                        for i in indicators
                    ],
                },
                indent=2,
            )
        )
        return 0

    grouped = group_by_type(indicators)
    if not grouped:
        print("no indicators found")
        return 0
    for kind, values in grouped.items():
        print(f"{kind} ({len(values)})")
        for value in values:
            rendered = (
                defang(value) if args.defang and kind not in ("md5", "sha1", "sha256") else value
            )
            scope = ip_scope(value) if kind.startswith("ipv") else None
            print(f"  {rendered}" + (f"  [{scope.value}]" if scope else ""))
    return 0


def cmd_timeline(args: argparse.Namespace) -> int:
    entries = timeline(analyse_file(args.path))
    if args.json:
        print(json.dumps(entries, indent=2))
        return 0
    for entry in entries:
        source = f" from {entry['source_ip']} ({entry['scope']})" if entry["source_ip"] else ""
        print(f"{entry['timestamp']}  {entry['event']}: {entry['detail']}{source}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="soctriage", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)

    email_parser = sub.add_parser("email", help="analyse a reported message")
    email_parser.add_argument("path", type=Path)
    email_parser.add_argument("--json", action="store_true")
    email_parser.add_argument(
        "-o", "--output", type=Path, help="write the Markdown report to a file"
    )
    email_parser.set_defaults(func=cmd_email)

    ioc_parser = sub.add_parser("ioc", help="extract and normalise indicators from a text file")
    ioc_parser.add_argument("path", type=Path)
    ioc_parser.add_argument("--json", action="store_true")
    ioc_parser.add_argument("--defang", action="store_true")
    ioc_parser.set_defaults(func=cmd_ioc)

    timeline_parser = sub.add_parser("timeline", help="delivery hops in time order")
    timeline_parser.add_argument("path", type=Path)
    timeline_parser.add_argument("--json", action="store_true")
    timeline_parser.set_defaults(func=cmd_timeline)

    args = parser.parse_args(argv)
    if not args.path.exists():
        print(f"error: {args.path} does not exist", file=sys.stderr)
        return 2
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
