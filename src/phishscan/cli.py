from __future__ import annotations

import argparse
import json
import sys

from .scanner import scan

ICON = {"SAFE": "🟢", "SUSPICIOUS": "🟡", "PHISHING": "🔴"}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="phishscan", description="Check if a link is phishing/scam.")
    p.add_argument("url")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--no-ai", action="store_true", help="skip Claude Code verdict")
    p.add_argument("--offline", action="store_true", help="heuristics only, no network")
    p.add_argument("--lang", default="pl", help="language of AI explanation")
    a = p.parse_args(argv)

    r = scan(a.url, network=not a.offline, use_ai=not a.no_ai and not a.offline, lang=a.lang)
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
    else:
        print(f"{ICON[r['verdict']]} {r['verdict']}  (score {r['score']}/100)  {r['url']}")
        for f in r["findings"]:
            print(f"  - [{f['code']}] {f['detail']}")
        if r["ai"]:
            print(f"\nClaude: {r['ai']['verdict']} ({r['ai'].get('confidence', '?')}%)")
            for reason in r["ai"].get("reasons", []):
                print(f"  - {reason}")
            if r["ai"].get("advice"):
                print(f"  -> {r['ai']['advice']}")
        print("\nPomocnicze narzędzie – nie gwarantuje bezpieczeństwa.")
    return {"SAFE": 0, "SUSPICIOUS": 1, "PHISHING": 2}[r["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
