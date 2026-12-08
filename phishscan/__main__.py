"""Command line:  python -m phishscan <url> [--online] [--format text|json|markdown|html]"""

import argparse
import json
import sys

from .analyzer import analyze
from .report import to_html, to_markdown


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="phishscan", description="Analyze a URL for phishing indicators.")
    p.add_argument("url")
    p.add_argument("--online", action="store_true", help="also check SSL certificate, domain age and reputation")
    p.add_argument("--format", choices=("text", "json", "markdown", "html"), default="text")
    a = p.parse_args(argv)
    try:
        r = analyze(a.url, online_checks=a.online)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if a.format == "json":
        print(json.dumps(r.to_dict(), indent=2))
    elif a.format == "markdown":
        print(to_markdown(r))
    elif a.format == "html":
        print(to_html(r))
    else:
        print(f"{r.score}/100 {r.level.upper()}  {r.verdict}")
        for f in r.findings:
            print(f"  +{f.points:<3} {f.id:<20} {f.message}")
        for n in r.notes:
            print(f"  note: {n}")
    return 1 if r.level == "high" else 0


if __name__ == "__main__":
    sys.exit(main())
