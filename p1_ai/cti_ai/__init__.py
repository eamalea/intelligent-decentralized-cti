"""cti_ai — P1 (IA, NLP & MITRE ATT&CK) of the Intelligent Decentralized CTI project.

Public entry point for other project members (P2/P3/P4)::

    from cti_ai import analyze_report
    result = analyze_report("text of a CTI report", report_id="r-001")

``result`` is a JSON-serialisable ``dict`` validated against
``cti_ai/schemas/analysis_result.schema.json``.
"""
from __future__ import annotations

__version__ = "1.0.0"

__all__ = ["__version__", "analyze_report", "CTIAnalyzer"]


def __getattr__(name: str):  # lazy import: keeps `import cti_ai` light-weight
    if name in ("analyze_report", "CTIAnalyzer"):
        from . import api

        return getattr(api, name)
    raise AttributeError(name)
