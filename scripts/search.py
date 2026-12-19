#!/usr/bin/env python3
"""Search the falcon-cql-hunts collection from the command line.

Examples:
  python3 scripts/search.py clickfix
  python3 scripts/search.py --cve CVE-2025-55182
  python3 scripts/search.py --category identity-cloud --attack T1528 --show
"""
import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INDEX = os.path.join(ROOT, "docs", "hunts.json")


def load():
    with open(INDEX, encoding="utf-8") as fh:
        return json.load(fh)


def haystack(h):
    return " ".join([
        h["id"], h["title"], h["category"], h.get("summary", ""),
        h.get("attack_text", ""), " ".join(h["cves"]), h.get("platform", ""),
        h.get("source", ""), h["query"],
    ]).lower()


def main(argv=None):
    data = load()
    cats = [c["key"] for c in data["categories"]]
    names = {c["key"]: c["name"] for c in data["categories"]}
    p = argparse.ArgumentParser(
        description="Search %d CrowdStrike Falcon CQL hunts." % data["count"],
        epilog="Terms are matched case-insensitively across the hunt ID, title, description, "
               "ATT&CK, CVE, platform, source and CQL query. All given terms and filters must match.")
    p.add_argument("terms", nargs="*", help="search terms (all must match)")
    p.add_argument("-c", "--category", choices=cats, help="limit to one category")
    p.add_argument("--cve", help="CVE ID or prefix, e.g. CVE-2025-55182 or CVE-2026")
    p.add_argument("-a", "--attack", help="MITRE ATT&CK technique, e.g. T1059 or T1059.001")
    p.add_argument("-p", "--platform", help="platform substring, e.g. Win, Lin, Mac")
    p.add_argument("-s", "--show", metavar="ID_OR_#", nargs="?", const="1",
                   help="print the full hunt: with no value, the first result; otherwise a hunt ID "
                        "or the result number from the list")
    p.add_argument("-q", "--query", action="store_true", help="with --show, print only the CQL")
    p.add_argument("-n", "--limit", type=int, default=0, help="maximum results to list (0 = all)")
    p.add_argument("--json", action="store_true", help="print matching hunt metadata as JSON")
    p.add_argument("--list-categories", action="store_true", help="print categories and counts")
    args = p.parse_args(argv)

    hunts = data["hunts"]
    if args.list_categories:
        for c in cats:
            print("%-15s %4d  %s" % (c, sum(1 for h in hunts if h["category"] == c), names[c]))
        return 0

    # --show ID with no other criteria: look the hunt up directly.
    if args.show and args.show != "1" and not args.show.isdigit() and not (args.terms or args.category or args.cve or args.attack or args.platform):
        match = [h for h in hunts if h["id"].lower() == args.show.lower()]
        if not match:
            print("No hunt with ID %s" % args.show, file=sys.stderr)
            return 1
        print_hunt(match[0], names, args.query)
        return 0

    res = hunts
    if args.category:
        res = [h for h in res if h["category"] == args.category]
    if args.cve:
        needle = args.cve.upper()
        res = [h for h in res if any(needle in c for c in h["cves"])]
    if args.attack:
        t = args.attack.upper()
        res = [h for h in res if any(a == t or a.startswith(t + ".") for a in h["attack"])]
    if args.platform:
        res = [h for h in res if args.platform.lower() in h["platform"].lower()]
    for term in args.terms:
        tl = term.lower()
        res = [h for h in res if tl in haystack(h)]

    if args.show:
        if not res:
            print("No matching hunts.", file=sys.stderr)
            return 1
        if args.show.isdigit():
            n = int(args.show)
            if n < 1 or n > len(res):
                print("Result number %d out of range (1-%d)." % (n, len(res)), file=sys.stderr)
                return 1
            chosen = res[n - 1]
        else:
            m = [h for h in res if h["id"].lower() == args.show.lower()]
            if not m:
                print("Hunt %s is not among the %d matches." % (args.show, len(res)), file=sys.stderr)
                return 1
            chosen = m[0]
        print_hunt(chosen, names, args.query)
        return 0

    if args.json:
        out = [{k: v for k, v in h.items() if k != "query"} for h in res]
        json.dump(out, sys.stdout, indent=2, ensure_ascii=False)
        print()
        return 0

    shown = res[: args.limit] if args.limit > 0 else res
    for i, h in enumerate(shown, 1):
        tags = []
        if h["cves"]:
            tags.append(",".join(h["cves"]))
        if h["attack"]:
            tags.append(",".join(h["attack"]))
        print("%3d  %-38s  %-14s  %s" % (i, h["id"], h["category"], h["title"]))
        print("     %s%s" % (h["path"], ("   [" + " | ".join(tags) + "]") if tags else ""))
    if len(shown) < len(res):
        print("... %d more (raise --limit)" % (len(res) - len(shown)))
    print("%d of %d hunts match. Show one with --show <#|ID>." % (len(res), len(hunts)))
    return 0 if res else 1


def print_hunt(h, names, query_only):
    if query_only:
        print(h["query"])
        return
    print("%s  %s" % (h["id"], h["title"]))
    print("Category : %s" % names.get(h["category"], h["category"]))
    print("File     : %s" % h["path"])
    print("Added    : %s" % h["date"])
    print("ATT&CK   : %s" % (h.get("attack_text") or "-"))
    print("CVE      : %s" % (", ".join(h["cves"]) or "-"))
    print("Platform : %s" % (h["platform"] or "-"))
    if h.get("source_url"):
        print("Source   : %s (%s)" % (h["source"], h["source_url"]))
    print("Summary  : %s" % h.get("summary", ""))
    print()
    print(h["query"])


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.exit(0)
