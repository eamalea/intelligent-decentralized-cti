"""Load any trained classifier by (family, name)."""
from __future__ import annotations

from ..config import get_settings
from .adapters import LongDocumentAdapter


def load_classifier(family: str, name: str, long_documents: bool = True):
    d = get_settings().models_dir
    if family in ("ml", "classical_ml"):
        from .ml_models import SklearnTextClassifier

        m = SklearnTextClassifier.load(d / "ml", name)
    elif family in ("dl", "deep_learning"):
        from .dl_models import TorchTextClassifier

        m = TorchTextClassifier.load(d / "dl", name)
    elif family == "transformer":
        from .transformer import TransformerClassifier

        m = TransformerClassifier.load(d / "transformer", name)
    else:
        raise ValueError(f"unknown model family {family!r}")
    if long_documents:
        wrapped = LongDocumentAdapter(m)
        wrapped.name = name
        wrapped.family = family
        return wrapped
    return m
