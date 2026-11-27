#!/usr/bin/env python3
"""Query OWASP ASVS 5.0 requirements from the bundled chapter files.

Examples:
  python3 asvs_lookup.py --id 8.2.2
  python3 asvs_lookup.py --chapter 6 --level 1
  python3 asvs_lookup.py --grep jwt --grep token
  python3 asvs_lookup.py --level 2 --format csv > checklist.csv
  python3 asvs_lookup.py --stats

IDs may be written as 8.2.2, V8.2.2 or v5.0.0-8.2.2. Repeated flags of the
same kind are OR-ed; different kinds of filter are AND-ed. Unknown --id values
are reported on stderr and make the exit status 1.
"""
import argparse
import csv
import re
import sys
from pathlib import Path

REF_DIR = Path(__file__).resolve().parent.parent / "references"
ROW = re.compile(r"^\|\s*\*\*(\d+\.\d+\.\d+)\*\*\s*\|\s*(.*?)\s*\|\s*([123])\s*\|\s*$")
CHAPTER = re.compile(r"^# (V\d+) (.+)$")
SECTION = re.compile(r"^## (V\d+\.\d+) (.+)$")
MD_ESCAPE = re.compile(r"\\([!-/:-@\[-`{-~])")
ID_PREFIX = re.compile(r"^(?:v\d+\.\d+\.\d+-)?v?", re.IGNORECASE)


def normalize(value):
    return ID_PREFIX.sub("", value.strip())


def load():
    reqs = []
    for path in sorted(REF_DIR.glob("v*.md")):
        chapter = section = ""
        for line in path.read_text(encoding="utf-8").splitlines():
            if m := CHAPTER.match(line):
                chapter = f"{m.group(1)} {m.group(2)}"
            elif m := SECTION.match(line):
                section = f"{m.group(1)} {m.group(2)}"
            elif m := ROW.match(line):
                reqs.append({
                    "id": m.group(1),
                    "level": int(m.group(3)),
                    "chapter": chapter,
                    "section": section,
                    "markdown": m.group(2),
                    "description": MD_ESCAPE.sub(r"\1", m.group(2)),
                    "file": path.name,
                })
    reqs.sort(key=lambda r: tuple(int(x) for x in r["id"].split(".")))
    return reqs


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--id", action="append", default=[], help="exact requirement id, e.g. 6.2.1 (repeatable)")
    p.add_argument("--chapter", action="append", default=[], help="chapter number, e.g. 8 or V8 (repeatable)")
    p.add_argument("--section", action="append", default=[], help="section, e.g. 8.2 (repeatable)")
    p.add_argument("--level", type=int, choices=[1, 2, 3], help="include requirements up to and including this level")
    p.add_argument("--grep", action="append", default=[], help="case-insensitive keyword; multiple --grep are OR-ed")
    p.add_argument("--format", choices=["md", "csv", "ids"], default="md")
    p.add_argument("--stats", action="store_true", help="print requirement counts per chapter and level")
    a = p.parse_args()

    reqs = load()
    if not reqs:
        sys.exit(f"no requirements found under {REF_DIR}")

    if a.stats:
        print("| Chapter | L1 | L2 | L3 | Total |\n| --- | ---: | ---: | ---: | ---: |")
        chapters = dict.fromkeys(r["chapter"] for r in reqs)
        for ch in chapters:
            c = [r for r in reqs if r["chapter"] == ch]
            n = [sum(r["level"] == lv for r in c) for lv in (1, 2, 3)]
            print(f"| {ch} | {n[0]} | {n[1]} | {n[2]} | {len(c)} |")
        n = [sum(r["level"] == lv for r in reqs) for lv in (1, 2, 3)]
        print(f"| **All** | {n[0]} | {n[1]} | {n[2]} | {len(reqs)} |")
        return

    ids = {normalize(i) for i in a.id}
    chapters = {normalize(c) for c in a.chapter}
    sections = {normalize(s) for s in a.section}
    words = [w.lower() for w in a.grep]

    unknown = sorted(ids - {r["id"] for r in reqs})
    if unknown:
        print(f"unknown ASVS 5.0 requirement id(s): {', '.join(unknown)}", file=sys.stderr)

    out = [
        r for r in reqs
        if (not ids or r["id"] in ids)
        and (not chapters or r["id"].split(".")[0] in chapters)
        and (not sections or ".".join(r["id"].split(".")[:2]) in sections)
        and (not a.level or r["level"] <= a.level)
        and (not words or any(w in (r["description"] + " " + r["section"]).lower() for w in words))
    ]

    if a.format == "ids":
        print("\n".join(r["id"] for r in out))
    elif a.format == "csv":
        w = csv.writer(sys.stdout)
        w.writerow(["id", "level", "chapter", "section", "description"])
        for r in out:
            w.writerow([f"v5.0.0-{r['id']}", r["level"], r["chapter"], r["section"], r["description"]])
    else:
        section = None
        for r in out:
            if r["section"] != section:
                section = r["section"]
                print(f"\n### {section}\n\n| ID | L | Requirement |\n| --- | :-: | --- |")
            print(f"| {r['id']} | {r['level']} | {r['markdown']} |")
        print(f"\n_{len(out)} requirement(s)_")

    if unknown:
        sys.exit(1)


if __name__ == "__main__":
    main()
