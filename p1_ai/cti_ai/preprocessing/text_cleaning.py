"""Text preprocessing shared by training and inference.

The *same* function (``clean_for_classification``) is used at training and at
inference time, which prevents train/serve skew.
"""
from __future__ import annotations

import re

# ATT&CK / report citation markers: "(Citation: FireEye APT28 2017)"
_CITATION = re.compile(r"\(Citation:[^)]*\)")
# markdown links "[text](https://...)" -> "text"
_MD_LINK = re.compile(r"\[([^\]]{1,200})\]\((?:https?://)?[^)\s]{1,500}\)")
_MULTI_WS = re.compile(r"\s+")

_REFANG_RULES = [
    (re.compile(r"\bhxxp(s?)\b", re.I), r"http\1"),
    (re.compile(r"\bh\*\*p(s?)\b", re.I), r"http\1"),
    (re.compile(r"\[\s*:\s*\]|\(\s*:\s*\)"), ":"),
    (re.compile(r"\[\s*://\s*\]"), "://"),
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)|\{dot\}", re.I), "."),
    (re.compile(r"\[\s*/\s*\]"), "/"),
    (re.compile(r"．|。|｡"), "."),  # full-width / ideographic dots
    (re.compile(r"\[\s*@\s*\]|\[at\]|\(at\)", re.I), "@"),
]


def refang(text: str) -> str:
    """Undo common IOC defanging conventions (``hxxp``, ``[.]``, ``(dot)`` ...)."""
    for rx, rep in _REFANG_RULES:
        text = rx.sub(rep, text)
    return text


def strip_citations(text: str) -> str:
    text = _CITATION.sub(" ", text)
    text = _MD_LINK.sub(r"\1", text)
    return text


# Replacing concrete indicator values by their *type* keeps the signal
# ("this report contains hashes / C2 URLs") while preventing the classifier from
# memorising specific values (which would not generalise and could leak
# family identity across splits).
_URL_RX = re.compile(r"\b(?:https?|hxxps?|ftp)(?:\[?:\]?|:)//\S+", re.I)
_HASH_RX = re.compile(r"(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f])", re.I)
_IP_RX = re.compile(r"(?<![\d.])(?:\d{1,3}(?:\.|\[\.\]|\(\.\))){3}\d{1,3}(?![\d.])")
_CVE_RX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_TECH_ID_RX = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def clean_for_classification(text: str, mask_technique_ids: bool = True, lowercase: bool = True) -> str:
    """Normalise a report for the text classifiers (TF-IDF / DL / transformer).

    ``lowercase=False`` is used for the cased transformer (SecureBERT)."""
    text = strip_citations(text)
    text = _URL_RX.sub(" iocurl ", text)
    text = _HASH_RX.sub(" iochash ", text)
    text = _IP_RX.sub(" iocip ", text)
    text = _CVE_RX.sub(" cveid ", text)
    if mask_technique_ids:
        text = _TECH_ID_RX.sub(" attackid ", text)
    text = text.replace("’", "'")
    text = _MULTI_WS.sub(" ", text).strip()
    return text.lower() if lowercase else text


_SENT_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\[\(\"'])|\n{2,}|\n(?=\s*[-*•])")


def split_sentences(text: str) -> list[tuple[int, int, str]]:
    """Light-weight sentence splitter returning (start, end, sentence) spans.

    Offsets refer to the *input* string so that evidence can be located in the
    original report. (A regex splitter is used on purpose: it is deterministic,
    dependency-free and robust to the "1.2.3.4" / "evil[.]com" tokens that
    confuse generic NLP sentence splitters.)
    """
    spans: list[tuple[int, int, str]] = []
    start = 0
    for m in _SENT_SPLIT.finditer(text):
        end = m.start()
        if text[start:end].strip():
            spans.append(_trim(text, start, end))
        start = m.end()
    if text[start:].strip():
        spans.append(_trim(text, start, len(text)))
    return spans


def _trim(text: str, start: int, end: int) -> tuple[int, int, str]:
    seg = text[start:end]
    lead = len(seg) - len(seg.lstrip())
    trail = len(seg) - len(seg.rstrip())
    s, e = start + lead, end - trail
    return s, e, text[s:e]
