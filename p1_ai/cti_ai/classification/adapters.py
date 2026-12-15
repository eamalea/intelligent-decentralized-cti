"""Model-agnostic adapters applied on top of any ``TextClassifier``.

PriorCorrected
    Converts posteriors estimated under the (imbalanced) training prior into
    posteriors under a uniform prior: p'(c|x) ∝ p(c|x) / π_train(c)
    (Saerens et al., 2002). The deployment class distribution of CTI reports is
    unknown, so a neutral prior is used instead of the corpus-specific one.

LongDocumentAdapter
    Training documents are short (a few sentences). A long report describes many
    behaviours, but its category is its main subject, which the title and summary
    state: only its first ``lead_chars`` characters are classified, in
    sentence-aligned windows whose probabilities are averaged. (Averaging the
    whole report drowns the subject in generic malware behaviour; the lead length
    was chosen on cisa_dev.) ``lead_chars=None`` uses the whole threat content.
"""
from __future__ import annotations

import re

import numpy as np

from ..preprocessing.text_cleaning import split_sentences

NON_THREAT_SECTIONS = re.compile(
    r"^\s*(?:#+\s*)?(?:mitigations?|recommendations?|recommended (?:actions|mitigations)|"
    r"validate security controls|resources|references|disclaimer|acknowledg(?:e)?ments?|"
    r"contact information|reporting|version history|revisions?|purpose|appendix [a-z]?:? ?mitigations?)\s*:?\s*$",
    re.I | re.M,
)


def select_threat_content(text: str, min_keep_ratio: float = 0.2) -> str:
    """Drop everything from the first non-threat section heading onwards,
    unless that would keep less than ``min_keep_ratio`` of the report."""
    m = NON_THREAT_SECTIONS.search(text)
    if m and m.start() >= min_keep_ratio * len(text):
        return text[:m.start()]
    return text


def chunk_text(text: str, target_chars: int = 900, max_chunks: int = 48) -> list[str]:
    sents = [s for _, _, s in split_sentences(text)]
    chunks, cur = [], ""
    for s in sents:
        if cur and len(cur) + len(s) > target_chars:
            chunks.append(cur)
            cur = ""
        cur = (cur + " " + s).strip()
    if cur:
        chunks.append(cur)
    if len(chunks) > max_chunks:  # evenly sample to bound inference cost
        idx = np.linspace(0, len(chunks) - 1, max_chunks).round().astype(int)
        chunks = [chunks[i] for i in sorted(set(idx))]
    return chunks or [text]


class PriorCorrected:
    def __init__(self, model, train_prior: np.ndarray) -> None:
        self.model = model
        self.prior = np.asarray(train_prior, dtype=float)
        self.name = f"{model.name}+prior"

    def predict_proba(self, texts: list[str]) -> np.ndarray:
        p = self.model.predict_proba(texts) / self.prior
        return p / p.sum(axis=1, keepdims=True)


class LongDocumentAdapter:
    def __init__(self, model, min_chars: int = 2500, target_chars: int = 900, max_chunks: int = 48,
                 drop_non_threat_sections: bool = True, lead_chars: int | None = 1200) -> None:
        self.model = model
        self.min_chars = min_chars
        self.target_chars = target_chars
        self.max_chunks = max_chunks
        self.drop = drop_non_threat_sections
        self.lead_chars = lead_chars
        self.name = f"{model.name}+chunked"

    def predict_proba(self, texts: list[str]) -> np.ndarray:
        out = []
        short_idx, short_txt = [], []
        for i, t in enumerate(texts):
            if len(t) < self.min_chars:
                short_idx.append(i)
                short_txt.append(t)
        short_p = self.model.predict_proba(short_txt) if short_txt else None
        res: dict[int, np.ndarray] = {}
        if short_p is not None:
            for k, i in enumerate(short_idx):
                res[i] = short_p[k]
        for i, t in enumerate(texts):
            if i in res:
                continue
            body = select_threat_content(t) if self.drop else t
            if self.lead_chars:
                body = body[: self.lead_chars]
            chunks = chunk_text(body, self.target_chars, self.max_chunks)
            res[i] = self.model.predict_proba(chunks).mean(axis=0)
        for i in range(len(texts)):
            out.append(res[i])
        return np.vstack(out)
