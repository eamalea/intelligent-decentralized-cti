"""Download CISA Cybersecurity Advisories (public-domain U.S. Government works)
and their companion STIX 2.x IOC files, with provenance.

Why CISA advisories?
  * They are real, full-length CTI reports, released into the public domain
    (U.S. Government work, 17 U.S.C. 105).
  * The *authors* list the ATT&CK techniques they observed and publish the IOCs
    as machine-readable STIX files. These author-provided lists are used as
    gold labels for the external benchmark, which avoids annotating the
    MITRE/IOC ground truth with our own extractor (circularity).

Usage:
    python scripts/fetch_cisa_advisories.py --ids-file data/annotations/cisa_advisory_ids.txt

The script is idempotent: cached files are reused. It only performs plain HTTP
GET requests to www.cisa.gov, with a delay between requests. It never contacts
any IOC contained in the advisories.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

BASE = "https://www.cisa.gov"
ADVISORY_URL = BASE + "/news-events/cybersecurity-advisories/{aid}"
USER_AGENT = "Mozilla/5.0 (compatible; cti-dataset-builder/1.0; academic research)"
ROOT = Path(__file__).resolve().parents[1]

BLOCK_TAGS = {
    "p", "div", "br", "li", "ul", "ol", "tr", "table", "h1", "h2", "h3", "h4",
    "h5", "h6", "section", "article", "header", "footer", "pre", "blockquote",
}
SKIP_TAGS = {"script", "style", "nav", "noscript", "svg", "form", "button", "iframe"}


class _MainTextParser(HTMLParser):
    """Very small HTML-to-text converter restricted to the <main> element."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_main = 0
        self.skip = 0
        self.parts: list[str] = []
        self.title: str | None = None
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        if tag == "main":
            self.in_main += 1
        if tag in SKIP_TAGS:
            self.skip += 1
        if tag == "title":
            self._in_title = True
        if self.in_main and not self.skip:
            if tag in ("td", "th"):
                self.parts.append(" | ")
            elif tag in BLOCK_TAGS:
                self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag == "main" and self.in_main:
            self.in_main -= 1
        if tag in SKIP_TAGS and self.skip:
            self.skip -= 1
        if tag == "title":
            self._in_title = False
        if self.in_main and not self.skip and tag in BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data):
        if self._in_title and self.title is None:
            self.title = data.strip()
        if self.in_main and not self.skip:
            self.parts.append(data)

    def text(self) -> str:
        raw = "".join(self.parts)
        raw = html.unescape(raw).replace("\xa0", " ")
        lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw.splitlines()]
        out, blank = [], 0
        for ln in lines:
            if not ln or ln == "|":
                blank += 1
                if blank <= 1:
                    out.append("")
                continue
            blank = 0
            out.append(ln)
        return "\n".join(out).strip()


def _get(url: str, timeout: int = 60) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https host)
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, b""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


STIX_PATTERNS = {
    "ipv4": re.compile(r"ipv4-addr:value\s*=\s*'([^']+)'"),
    "domain": re.compile(r"domain-name:value\s*=\s*'([^']+)'"),
    "url": re.compile(r"url:value\s*=\s*'([^']+)'"),
    "md5": re.compile(r"hashes\.'?MD5'?\s*=\s*'([0-9a-fA-F]{32})'"),
    "sha256": re.compile(r"hashes\.'?SHA-?256'?\s*=\s*'([0-9a-fA-F]{64})'"),
}
OBSERVABLE_TYPES = {"ipv4-addr": "ipv4", "domain-name": "domain", "url": "url"}


def parse_stix_iocs(bundle: dict) -> dict[str, list[str]]:
    """Return author-provided IOCs of the 5 P1 types found in a STIX 2.x bundle."""
    found: dict[str, set[str]] = {k: set() for k in STIX_PATTERNS}
    for obj in bundle.get("objects", []):
        pattern = obj.get("pattern")
        if isinstance(pattern, str):
            for typ, rx in STIX_PATTERNS.items():
                for m in rx.findall(pattern):
                    found[typ].add(m.strip())
        typ = OBSERVABLE_TYPES.get(obj.get("type", ""))
        if typ and isinstance(obj.get("value"), str):
            found[typ].add(obj["value"].strip())
        if obj.get("type") == "file" and isinstance(obj.get("hashes"), dict):
            for k, v in obj["hashes"].items():
                kk = k.upper().replace("-", "")
                if kk == "MD5":
                    found["md5"].add(v.strip())
                elif kk == "SHA256":
                    found["sha256"].add(v.strip())
    return {k: sorted(v) for k, v in found.items()}


_X_IP = re.compile(r"<AddressObj:Address_Value[^>]*>\s*([0-9.]+)\s*<")
_X_DOM = re.compile(r"<DomainNameObj:Value[^>]*>\s*([^<\s]+)\s*<")
_X_URL = re.compile(r"<URIObj:Value[^>]*>\s*([^<\s]+)\s*<")
_X_HASH = re.compile(r"<cyboxCommon:Simple_Hash_Value[^>]*>\s*([0-9a-fA-F]+)\s*<")


def parse_stix1_xml_iocs(xml: str) -> dict[str, list[str]]:
    """Minimal STIX 1.x (CybOX) parser for the 5 P1 IOC types (regex, no XML entity expansion)."""
    xml = html.unescape(xml) if "&lt;" not in xml else xml
    hashes = [h.lower() for h in _X_HASH.findall(xml)]
    return {
        "ipv4": sorted(set(_X_IP.findall(xml))),
        "domain": sorted(set(_X_DOM.findall(xml))),
        "url": sorted(set(_X_URL.findall(xml))),
        "md5": sorted({h for h in hashes if len(h) == 32}),
        "sha256": sorted({h for h in hashes if len(h) == 64}),
    }


def fetch_one(aid: str, out_dir: Path, delay: float) -> dict | None:
    adir = out_dir / aid
    adir.mkdir(parents=True, exist_ok=True)
    page_path = adir / "page.html"
    url = ADVISORY_URL.format(aid=aid)
    if not page_path.exists():
        status, body = _get(url)
        time.sleep(delay)
        if status != 200 or not body:
            print(f"[skip] {aid}: HTTP {status}", file=sys.stderr)
            return None
        page_path.write_bytes(body)
    body = page_path.read_bytes()
    page = body.decode("utf-8", errors="replace")

    parser = _MainTextParser()
    parser.feed(page)
    text = parser.text()
    title = (parser.title or aid).split("|")[0].strip()

    json_links = sorted(set(re.findall(r'href="([^"]+stix[^"]*\.json)"', page, re.I)))
    xml_links = sorted(set(re.findall(r'href="([^"]+stix[^"]*\.xml)"', page, re.I)))
    # prefer STIX 2 JSON; fall back to STIX 1.x XML for older advisories
    stix_links = [(lk, "json") for lk in json_links] or [(lk, "xml") for lk in xml_links]
    iocs: dict[str, list[str]] = {k: [] for k in STIX_PATTERNS}
    stix_meta = []
    for i, (link, kind) in enumerate(stix_links):
        stix_path = adir / f"stix_{i}.{kind}"
        full = link if link.startswith("http") else BASE + link
        if not stix_path.exists():
            status, data = _get(full)
            time.sleep(delay)
            if status != 200 or not data:
                continue
            stix_path.write_bytes(data)
        data = stix_path.read_bytes()
        if kind == "xml":
            parsed = parse_stix1_xml_iocs(data.decode("utf-8", errors="replace"))
        else:
            try:
                bundle = json.loads(data.decode("utf-8-sig"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            parsed = parse_stix_iocs(bundle)
        for k, v in parsed.items():
            iocs[k] = sorted(set(iocs[k]) | set(v))
        stix_meta.append({"url": full, "sha256": _sha256(data)})

    date_m = re.search(r"Release Date\s*\n*\s*([A-Z][a-z]+ \d{1,2}, \d{4})", text)
    return {
        "advisory_id": aid.upper(),
        "title": title,
        "url": url,
        "release_date": date_m.group(1) if date_m else None,
        "page_sha256": _sha256(body),
        "retrieved_at": datetime.fromtimestamp(page_path.stat().st_mtime, timezone.utc).isoformat(),
        "stix_files": stix_meta,
        "stix_iocs": iocs,
        "text": text,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ids-file", type=Path, default=ROOT / "data/annotations/cisa_advisory_ids.txt")
    ap.add_argument("--out-dir", type=Path, default=ROOT / "data/raw/cisa")
    ap.add_argument("--output", type=Path, default=ROOT / "data/raw/cisa/advisories.jsonl")
    ap.add_argument("--delay", type=float, default=1.0, help="seconds between HTTP requests")
    args = ap.parse_args()

    ids = []
    for line in args.ids_file.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if re.fullmatch(r"aa\d{2}-\d{3}[a-z]", line):
            ids.append(line)
    ids = sorted(set(ids))
    args.out_dir.mkdir(parents=True, exist_ok=True)
    n = 0
    with args.output.open("w", encoding="utf-8") as fh:
        for aid in ids:
            rec = fetch_one(aid, args.out_dir, args.delay)
            if rec is None:
                continue
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            n += 1
            print(f"[ok] {rec['advisory_id']}: {rec['title'][:90]} | iocs="
                  f"{ {k: len(v) for k, v in rec['stix_iocs'].items()} }")
    print(f"wrote {n} advisories -> {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
