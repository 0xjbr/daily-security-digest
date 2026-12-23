"""Write today's digest of CISA's Known Exploited Vulnerabilities (KEV) catalog.

Standard library only. Safe to run many times a day: once a day's digest has
been written from live data, later runs change nothing.
"""

import json
import sys
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

SOURCES = (
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
)
RIYADH = timezone(timedelta(hours=3))
ROOT = Path(__file__).resolve().parent
SEEN = ROOT / "data" / "seen.txt"
README = ROOT / "README.md"
START, END = "<!-- latest:start -->", "<!-- latest:end -->"
UNAVAILABLE = "Source unavailable"


def fetch():
    for url in SOURCES:
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                catalog = json.load(response)
            if catalog.get("vulnerabilities"):
                return catalog
            print(f"empty catalog: {url}", file=sys.stderr)
        except (OSError, ValueError) as error:
            print(f"failed: {url}: {error}", file=sys.stderr)
    return None


def cell(text):
    text = " ".join(str(text).split())
    return text.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def table(items):
    rows = ["| CVE | Product | Vulnerability | Added | Fix due | Ransomware |", "|---|---|---|---|---|---|"]
    for v in items:
        cve = cell(v["cveID"])
        product = cell(f"{v.get('vendorProject', '')} {v.get('product', '')}")
        ransomware = "**Yes**" if v.get("knownRansomwareCampaignUse") == "Known" else "-"
        rows.append(
            f"| [{cve}](https://nvd.nist.gov/vuln/detail/{cve}) | {product} "
            f"| {cell(v.get('vulnerabilityName', ''))} | {v['dateAdded']} | {v.get('dueDate') or '-'} | {ransomware} |"
        )
    return "\n".join(rows)


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def main():
    today = datetime.now(RIYADH).date()
    page = ROOT / "digests" / f"{today:%Y}" / f"{today:%m}" / f"{today}.md"
    if page.exists() and UNAVAILABLE not in page.read_text(encoding="utf-8"):
        print(f"{today}: already done")
        return

    catalog = fetch()
    if catalog is None:
        write(page, f"# {today}\n\n{UNAVAILABLE}: the CISA catalog could not be reached.\n")
        print(f"{today}: source unavailable")
        return

    items = sorted(
        catalog["vulnerabilities"], key=lambda v: (v["dateAdded"], v["cveID"]), reverse=True
    )
    if SEEN.exists():
        seen = set(SEEN.read_text(encoding="utf-8").split())
        new = [v for v in items if v["cveID"] not in seen]
        heading = "New since the previous digest"
    else:
        week_ago = str(today - timedelta(days=7))
        new = [v for v in items if v["dateAdded"] >= week_ago]
        heading = "Added in the last 7 days (first digest)"

    ransomware = sum(v.get("knownRansomwareCampaignUse") == "Known" for v in items)
    summary = (
        f"- Catalog version: {catalog.get('catalogVersion', '-')}\n"
        f"- Total known exploited vulnerabilities: {len(items)}\n"
        f"- Used in ransomware campaigns: {ransomware}\n"
    )
    body = table(new) if new else "No new entries."
    write(page, f"# {today}\n\n{summary}\n## {heading}: {len(new)}\n\n{body}\n")
    write(SEEN, "\n".join(sorted(v["cveID"] for v in items)) + "\n")

    readme = README.read_text(encoding="utf-8")
    before, rest = readme.split(START, 1)
    after = rest.split(END, 1)[1]
    link = page.relative_to(ROOT).as_posix()
    latest = f"\n**[{today}]({link})**\n\n{summary}\n{table(items[:10])}\n"
    write(README, before + START + latest + END + after)
    print(f"{today}: {len(new)} new of {len(items)}")


if __name__ == "__main__":
    main()
