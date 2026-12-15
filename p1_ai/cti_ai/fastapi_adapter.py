"""Optional FastAPI router factory for P4 (the global API itself belongs to P4).

    # in P4's application (FastAPI must be installed by P4)
    from cti_ai.fastapi_adapter import create_router
    app.include_router(create_router(), prefix="/p1")

Exposes ``POST /analyze`` (AnalyzeRequest -> AnalysisResult) and
``GET /health``. Analysis is CPU-bound: it runs in FastAPI's threadpool
because the endpoint is declared with ``def`` (not ``async def``).
"""
from __future__ import annotations

from .api import CTIAnalyzer, ModelNotAvailableError
from .schemas import AnalysisResult, AnalyzeRequest
from .security import InvalidInputError


def create_router(analyzer: CTIAnalyzer | None = None):
    try:
        from fastapi import APIRouter, HTTPException
    except ImportError as exc:  # pragma: no cover - depends on P4 environment
        raise ImportError("FastAPI is not installed (it is a P4 dependency)") from exc

    router = APIRouter(tags=["P1 - AI/NLP/MITRE"])
    state = {"analyzer": analyzer}

    def get_analyzer() -> CTIAnalyzer:
        if state["analyzer"] is None:
            state["analyzer"] = CTIAnalyzer()
        return state["analyzer"]

    @router.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @router.post("/analyze", response_model=AnalysisResult)
    def analyze(req: AnalyzeRequest) -> dict:
        try:
            return get_analyzer().analyze(req.text, report_id=req.report_id, source=req.source,
                                          include_explanations=req.include_explanations,
                                          include_suspected_false_positives=req.include_suspected_false_positives,
                                          mitre_top_k=req.mitre_top_k)
        except InvalidInputError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except ModelNotAvailableError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    return router
