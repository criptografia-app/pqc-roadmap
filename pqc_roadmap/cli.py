"""CLI: inventory JSON -> roadmap markdown (default) or findings JSON.

Usage:
    python -m pqc_roadmap examples/sample-inventory.json
    python -m pqc_roadmap examples/sample-inventory.json -o roadmap.md
    python -m pqc_roadmap examples/sample-inventory.json --format json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .generator import analyse, finding_to_dict, render_markdown


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pqc-roadmap",
        description="Generate a CBOM-style table and phased PQC "
        "migration roadmap from a cryptographic inventory (beta).",
    )
    parser.add_argument("inventory", help="inventory JSON file")
    parser.add_argument(
        "--format", choices=("markdown", "json"), default="markdown"
    )
    parser.add_argument("-o", "--output", help="write here instead of stdout")
    args = parser.parse_args(argv)

    try:
        inventory = json.loads(
            Path(args.inventory).read_text(encoding="utf-8")
        )
        findings = analyse(inventory)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        output = json.dumps(
            [finding_to_dict(f) for f in findings], indent=2
        ) + "\n"
    else:
        output = render_markdown(inventory, findings)

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
        print(f"wrote {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
