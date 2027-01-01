"""Hybrid IOC extraction engine.

Pipeline (per report)::

    raw text --> candidate matching (defang-tolerant regexes, offsets kept)
             --> syntactic validation + normalisation (validators.py)
             --> span arbitration (an IP inside a URL is not a standalone IP...)
             --> context analysis (cue words, version/file context, hash labels)
             --> confidence scoring + false-positive flags
             --> de-duplication (type, normalised value) keeping every occurrence
             --> report-level inconsistency detection

Deterministic rules carry the syntax; the "NLP" part is the context analysis
around each candidate (cue words, hash labels, version/file mentions), which is
where most false positives of pure-regex extractors come from.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from . import patterns as P
from .validators import (
    Validation,
    trim_url_tail,
    validate_domain,
    validate_hash,
    validate_ipv4,
    validate_url,
)

EXTRACTOR_VERSION = "ioc-hybrid-1.0"
IOC_TYPES = ("ipv4", "domain", "url", "md5", "sha256")

BASE_CONFIDENCE = {"sha256": 0.95, "md5": 0.90, "url": 0.85, "ipv4": 0.80, "domain": 0.70}
PENALTIES = {
    "documentation_range": 0.60, "loopback": 0.60, "unspecified_address": 0.60, "multicast": 0.50,
    "reserved_range": 0.50, "link_local": 0.60, "private_range": 0.60, "version_like": 0.50,
    "public_dns_resolver": 0.45, "schemeless": 0.15, "cidr_notation": 0.20,
    "filename_like": 0.40, "file_context": 0.15, "common_benign_domain": 0.45,
    "host_common_benign_domain": 0.45, "host_documentation_range": 0.65, "host_loopback": 0.65,
    "host_private_range": 0.3, "low_entropy": 0.70, "all_digits": 0.30, "all_letters": 0.30,
    "hash_label_mismatch": 0.25, "mixed_case_identifier": 0.25, "code_identifier": 0.45, "from_email": 0.10,
    "not_defanged_in_defanged_report": 0.30, "government_domain": 0.40, "host_government_domain": 0.35,
    "webmail_provider": 0.40, "public_ip_lookup_service": 0.35, "single_char_label": 0.35, "small_octets": 0.30,
    "reserved_tld": 0.05,
}
# dotted programming identifiers whose last label happens to be a valid TLD
CODE_IDENTIFIER = re.compile(
    r"^(?:system|wscript|window|document|java|javax|scripting|activexobject|winhttp|msxml\d?)\.(?=[A-Za-z])", re.I)
BONUSES = {"defanged": 0.15, "context_cue": 0.05, "hash_label_match": 0.05}


@dataclass
class Occurrence:
    start: int
    end: int
    raw: str


@dataclass
class IOC:
    type: str
    value: str
    raw: str
    start: int
    end: int
    context: str
    confidence: float
    defanged: bool = False
    flags: list[str] = field(default_factory=list)
    suspected_false_positive: bool = False
    false_positive_reasons: list[str] = field(default_factory=list)
    attributes: dict = field(default_factory=dict)
    occurrences: list[Occurrence] = field(default_factory=list)
    count: int = 1
    provenance: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["occurrences"] = [asdict(o) if not isinstance(o, dict) else o for o in self.occurrences]
        return d


@dataclass
class ExtractionResult:
    iocs: list[IOC]
    inconsistencies: list[dict]
    stats: dict

    def to_dict(self) -> dict:
        return {
            "iocs": [i.to_dict() for i in self.iocs],
            "inconsistencies": self.inconsistencies,
            "stats": self.stats,
        }


class IOCExtractor:
    """Extract, validate, normalise, score and de-duplicate IOCs."""

    def __init__(self, context_window: int = 80, min_confidence: float = 0.5,
                 keep_false_positives: bool = True) -> None:
        self.context_window = context_window
        self.min_confidence = min_confidence
        self.keep_false_positives = keep_false_positives

    # ------------------------------------------------------------------ API
    def extract(self, text: str, report_id: str = "", source: str = "") -> ExtractionResult:
        if not isinstance(text, str):
            raise TypeError("text must be str")
        candidates: list[IOC] = []
        taken: list[tuple[int, int]] = []

        def overlaps(s: int, e: int) -> bool:
            return any(s < te and ts < e for ts, te in taken)

        # 1) URLs with scheme (highest priority: they contain hosts/paths)
        for m in P.URL.finditer(text):
            raw = trim_url_tail(m.group("url"))
            s, e = m.start("url"), m.start("url") + len(raw)
            v = validate_url(P.refang_ioc(raw))
            if v.valid:
                candidates.append(self._make("url", raw, s, e, v, text))
                taken.append((s, e))
        # 2) scheme-less URLs (domain/ip + path)
        for m in P.SCHEMELESS_URL.finditer(text):
            raw = trim_url_tail(m.group("url"))
            s, e = m.start("url"), m.start("url") + len(raw)
            if overlaps(s, e):
                continue
            path = P.refang_ioc(raw).split("/", 1)[1] if "/" in raw else ""
            if not re.search(r"[A-Za-z0-9]", path):
                continue
            v = validate_url(P.refang_ioc(raw), schemeless=True)
            if v.valid:
                candidates.append(self._make("url", raw, s, e, v, text))
                taken.append((s, e))
        # 3) hashes
        for rx, typ, n in ((P.SHA256, "sha256", 64), (P.MD5, "md5", 32)):
            for m in rx.finditer(text):
                s, e = m.span("hash")
                if overlaps(s, e):
                    continue
                v = validate_hash(m.group("hash"), n)
                if v.valid:
                    candidates.append(self._make(typ, m.group("hash"), s, e, v, text))
                    taken.append((s, e))
        # 4) IPv4
        for m in P.IPV4.finditer(text):
            s, e = m.span("ip")
            if overlaps(s, e):
                continue
            raw = m.group("ip")
            v = validate_ipv4(P.refang_ioc(raw))
            if not v.valid:
                continue
            if m.group("port"):
                v.attributes["port"] = int(m.group("port"))
            cidr = re.match(r"/(\d{1,2})\b", text[m.end():m.end() + 3])
            if cidr:
                v.flags.append("cidr_notation")  # a network range, not a single host
                v.attributes["cidr_prefix"] = int(cidr.group(1))
            candidates.append(self._make("ipv4", raw, s, e, v, text))
            taken.append((s, m.end()))
        # 5) domains
        for m in P.DOMAIN.finditer(text):
            s, e = m.span("domain")
            if overlaps(s, e):
                continue
            raw = m.group("domain")
            v = validate_domain(P.refang_ioc(raw))
            if not v.valid:
                continue
            if s > 0 and text[s - 1] == "@":
                v.flags.append("from_email")
            if raw != raw.lower() and raw != raw.upper() and not P.count_defang_tokens(raw):
                v.flags.append("mixed_case_identifier")  # System.IO, WScript.Shell, Foo.Bar.App ...
            if CODE_IDENTIFIER.match(raw):
                v.flags.append("code_identifier")
            candidates.append(self._make("domain", raw, s, e, v, text))
            taken.append((s, e))

        # report-level signal: when the author defangs indicators, the URLs and
        # domains left "live" are usually references (advisory links, vendors)
        report_defangs = any(c.defanged for c in candidates)
        for c in candidates:
            if report_defangs and c.type in ("url", "domain") and not c.defanged:
                c.flags = sorted(set(c.flags) | {"not_defanged_in_defanged_report"})
            self._score(c)
            c.provenance = {
                "report_id": report_id, "source": source, "extractor": EXTRACTOR_VERSION,
                "char_start": c.start, "char_end": c.end,
            }
        iocs = self._deduplicate(candidates)
        inconsistencies = self._inconsistencies(iocs)
        if not self.keep_false_positives:
            iocs = [i for i in iocs if not i.suspected_false_positive]
        iocs.sort(key=lambda i: (i.start, i.type))
        stats = {
            "n_candidates": len(candidates),
            "n_unique": len(iocs),
            "by_type": {t: sum(1 for i in iocs if i.type == t) for t in IOC_TYPES},
            "n_suspected_false_positives": sum(1 for i in iocs if i.suspected_false_positive),
            "extractor_version": EXTRACTOR_VERSION,
        }
        return ExtractionResult(iocs, inconsistencies, stats)

    # ------------------------------------------------------------ internals
    def _make(self, typ: str, raw: str, s: int, e: int, v: Validation, text: str) -> IOC:
        w = self.context_window
        left = text[max(0, s - w):s]
        right = text[e:e + w]
        context = (left + raw + right).replace("\n", " ")
        flags = list(v.flags)
        defanged = P.count_defang_tokens(raw) > 0
        if defanged:
            flags.append("defanged")

        # --- context analysis
        if typ == "ipv4" and P.VERSION_PREFIX.search(text[max(0, s - 20):s]):
            flags.append("version_like")
        if typ == "domain" and "filename_like" in flags:
            if P.FILE_CONTEXT.search(left[-40:] + " " + right[:25]) or re.search(r"[\\/]$", left):
                flags.append("file_context")
        if typ in ("md5", "sha256"):
            labels = P.HASH_LABEL.findall(text[max(0, s - 40):s])
            if labels:
                lab = labels[-1].lower().replace("-", "")
                expected = {"md5": "md5", "sha256": "sha256"}[typ]
                if lab == expected:
                    flags.append("hash_label_match")
                elif lab in ("md5", "sha1", "sha256", "sha512", "sha384"):
                    flags.append("hash_label_mismatch")
                    v.attributes["declared_algorithm"] = lab
        if typ == "ipv4" and not defanged and all(int(o) <= 20 for o in v.value.split(".")):
            flags.append("small_octets")  # "2.0.0.17", "1.8.1.17": usually product versions
        if P.CONTEXT_CUES.search(left[-60:] + " " + right[:60]):
            flags.append("context_cue")
        return IOC(
            type=typ, value=v.value, raw=raw, start=s, end=e, context=context.strip(),
            confidence=0.0, defanged=defanged, flags=sorted(set(flags)),
            attributes=dict(v.attributes), occurrences=[Occurrence(s, e, raw)],
        )

    def _score(self, c: IOC) -> None:
        """Transparent additive confidence model (see docs/ARCHITECTURE.md, "IOC engine details")."""
        conf = BASE_CONFIDENCE[c.type]
        applied = []
        for f in c.flags:
            if f == "filename_like" and c.defanged:
                continue  # an explicitly defanged value is meant as a domain
            pen = PENALTIES.get(f, 0.0)
            if pen:
                applied.append(f)
            conf -= pen
            conf += BONUSES.get(f, 0.0)
        c.confidence = round(min(1.0, max(0.0, conf)), 3)
        c.suspected_false_positive = c.confidence < self.min_confidence
        c.false_positive_reasons = sorted(applied) if c.suspected_false_positive else []

    @staticmethod
    def _deduplicate(cands: list[IOC]) -> list[IOC]:
        merged: dict[tuple[str, str], IOC] = {}
        for c in sorted(cands, key=lambda x: x.start):
            key = (c.type, c.value)
            if key not in merged:
                merged[key] = c
                continue
            m = merged[key]
            m.occurrences.extend(c.occurrences)
            m.count += 1
            m.defanged = m.defanged or c.defanged
            m.flags = sorted(set(m.flags) | set(c.flags))
            if c.confidence > m.confidence:  # keep the best-supported occurrence as primary
                m.confidence, m.context = c.confidence, c.context
                m.suspected_false_positive = c.suspected_false_positive
                m.false_positive_reasons = c.false_positive_reasons
        for m in merged.values():
            raws = {o.raw for o in m.occurrences}
            m.attributes["distinct_surface_forms"] = len(raws)
        return list(merged.values())

    @staticmethod
    def _inconsistencies(iocs: list[IOC]) -> list[dict]:
        out: list[dict] = []
        for i in iocs:
            if "hash_label_mismatch" in i.flags:
                out.append({"code": "hash_label_mismatch", "ioc": i.value, "type": i.type,
                            "message": f"text labels this value as {i.attributes.get('declared_algorithm')} "
                                       f"but its length matches {i.type}"})
            if i.type == "ipv4" and i.attributes.get("ip_class") not in (None, "public"):
                out.append({"code": "non_routable_ip", "ioc": i.value, "type": i.type,
                            "message": f"IPv4 is in a {i.attributes['ip_class']} range: not a valid "
                                       f"Internet indicator"})
            if i.type == "url" and any(f in i.flags for f in ("host_private_range", "host_documentation_range",
                                                                "host_loopback")):
                out.append({"code": "non_routable_url_host", "ioc": i.value, "type": i.type,
                            "message": "URL host is not publicly routable"})
            if "leading_zeros" in i.flags:
                out.append({"code": "ambiguous_ip_notation", "ioc": i.value, "type": i.type,
                            "message": "octet with leading zeros (octal ambiguity); normalised as decimal"})
            if len(i.occurrences) > 1:
                defanged = {P.count_defang_tokens(o.raw) > 0 for o in i.occurrences}
                if defanged == {True, False}:
                    out.append({"code": "mixed_defanging", "ioc": i.value, "type": i.type,
                                "message": "indicator appears both defanged and live in the report"})
        # the same domain declared both benign (reference) and as a URL host of an IOC
        hosts = {i.attributes.get("host") for i in iocs if i.type == "url"}
        for i in iocs:
            if i.type == "domain" and "common_benign_domain" in i.flags and i.value in hosts:
                out.append({"code": "benign_domain_in_ioc_url", "ioc": i.value, "type": i.type,
                            "message": "common benign domain also used as host of an extracted URL"})
        return out


_default: IOCExtractor | None = None


def extract_iocs(text: str, report_id: str = "", source: str = "") -> ExtractionResult:
    global _default
    if _default is None:
        _default = IOCExtractor()
    return _default.extract(text, report_id=report_id, source=source)
