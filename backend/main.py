"""API REST de la plateforme (documentation interactive : /docs)."""
from __future__ import annotations

import logging
import secrets
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader

from . import schemas as s
from .config import load_settings
from .errors import PlatformError, Unauthorized
from .service import CtiService

log = logging.getLogger("cti.api")
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False, description="Clé d'une organisation (A, B ou C)")


def get_service(request: Request) -> CtiService:
    return request.app.state.service


def current_org(request: Request, key: Annotated[str | None, Depends(api_key_header)]) -> str:
    """Associe la clé à une organisation, en temps constant."""
    organization = None
    for org, expected in get_service(request).settings.org_api_keys.items():
        if key and secrets.compare_digest(key.encode(), expected.encode()):
            organization = org
    if organization is None:
        raise Unauthorized("Clé d'API absente ou invalide (en-tête X-API-Key).")
    return organization


Service = Annotated[CtiService, Depends(get_service)]
Org = Annotated[str, Depends(current_org)]
ERRORS = {code: {"description": text} for code, text in {
    400: "Contenu refusé", 401: "Clé absente ou invalide", 403: "Action interdite à cette organisation",
    404: "Ressource inconnue", 409: "Conflit avec l'état actuel", 502: "Refus de MISP ou de la blockchain",
    503: "MISP, blockchain ou modèle indisponible"}.items()}


def create_app(service: CtiService | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.service = service or CtiService(load_settings())
        yield
        if service is None:
            app.state.service.storage.close()

    app = FastAPI(title="Plateforme CTI intelligente et décentralisée", version="1.0.0", lifespan=lifespan,
                  description="Analyse NLP/ML, enrichissement MITRE ATT&CK, partage MISP et validation Ethereum.")

    @app.exception_handler(PlatformError)
    async def platform_error(_: Request, exc: PlatformError) -> JSONResponse:
        return JSONResponse({"error": exc.code, "message": exc.message, "details": exc.details}, exc.http_status)

    @app.exception_handler(Exception)
    async def unexpected_error(_: Request, exc: Exception) -> JSONResponse:
        log.error("erreur inattendue", exc_info=exc)
        return JSONResponse({"error": "internal_error", "message": "Erreur interne.", "details": {}}, 500)

    @app.get("/health", tags=["Supervision"])
    def health(service: Service) -> dict:
        return service.health()

    prefix = "/api/v1"

    @app.post(f"{prefix}/reports", response_model=s.ReportOut, status_code=201, responses=ERRORS, tags=["Rapports"])
    def import_report(body: s.ReportIn, org: Org, service: Service):
        """Importe un rapport sans l'analyser."""
        return service.import_report(org, body.model_dump())

    @app.post(f"{prefix}/reports/analyze", response_model=s.ReportOut, responses=ERRORS, tags=["Rapports"])
    def analyze(body: s.AnalyzeIn, org: Org, service: Service):
        """Analyse un rapport importé (report_id) ou importe et analyse un nouveau rapport."""
        if body.report_id:
            return service.analyze(org, body.report_id)
        return service.analyze_new(org, body.model_dump(exclude={"report_id"}))

    @app.get(f"{prefix}/reports", response_model=list[s.ReportSummary], responses=ERRORS, tags=["Rapports"])
    def list_reports(_: Org, service: Service):
        return service.list_reports()

    @app.get(f"{prefix}/reports/{{report_id}}", response_model=s.ReportOut, responses=ERRORS, tags=["Rapports"])
    def get_report(report_id: str, _: Org, service: Service):
        return service.report(report_id)

    @app.get(f"{prefix}/reports/{{report_id}}/correlations", response_model=list[s.CorrelationOut],
             responses=ERRORS, tags=["Rapports"])
    def correlations(report_id: str, _: Org, service: Service):
        return service.correlations(report_id)

    @app.get(f"{prefix}/reports/{{report_id}}/audit", responses=ERRORS, tags=["Rapports"])
    def audit(report_id: str, _: Org, service: Service) -> list[dict]:
        """Journal applicatif du rapport."""
        return service.audit(report_id)

    @app.post(f"{prefix}/reports/{{report_id}}/misp", status_code=201, responses=ERRORS, tags=["MISP"])
    def publish_misp(report_id: str, org: Org, service: Service) -> dict:
        """Crée l'événement MISP (IOC, provenance, tags MITRE)."""
        return service.publish_misp(org, report_id)

    @app.get(f"{prefix}/reports/{{report_id}}/misp", responses=ERRORS, tags=["MISP"])
    def get_misp(report_id: str, _: Org, service: Service) -> dict:
        """Relit l'événement dans MISP."""
        return service.misp_event(report_id)

    @app.post(f"{prefix}/reports/{{report_id}}/submit", response_model=s.StatusOut, responses=ERRORS,
              tags=["Validation"])
    def submit(report_id: str, org: Org, service: Service):
        """Enregistre l'empreinte SHA-256 sur Ethereum (crée l'événement MISP s'il manque)."""
        return service.submit(org, report_id)

    @app.post(f"{prefix}/reports/{{report_id}}/vote", response_model=s.StatusOut, responses=ERRORS,
              tags=["Validation"])
    def vote(report_id: str, body: s.VoteIn, org: Org, service: Service):
        return service.vote(org, report_id, body.approve, body.comment)

    @app.post(f"{prefix}/reports/{{report_id}}/finalize", response_model=s.StatusOut, responses=ERRORS,
              tags=["Validation"])
    def finalize(report_id: str, org: Org, service: Service):
        """Clôture un vote incomplet une fois le délai dépassé."""
        return service.finalize(org, report_id)

    @app.get(f"{prefix}/reports/{{report_id}}/status", response_model=s.StatusOut, responses=ERRORS,
             tags=["Validation"])
    def status(report_id: str, _: Org, service: Service):
        return service.status(report_id)

    @app.post(f"{prefix}/reports/{{report_id}}/verify", response_model=s.VerifyOut, responses=ERRORS,
              tags=["Validation"])
    def verify(report_id: str, body: s.VerifyIn, _: Org, service: Service):
        """Compare l'empreinte recalculée à celle du contrat."""
        return service.verify(report_id, body.text)

    @app.get(f"{prefix}/organizations", response_model=list[s.OrganizationOut], responses=ERRORS,
             tags=["Organisations"])
    def organizations(_: Org, service: Service):
        return service.organizations()

    @app.get(f"{prefix}/organizations/{{org_id}}/reputation", response_model=s.ReputationOut, responses=ERRORS,
             tags=["Organisations"])
    def reputation(org_id: str, _: Org, service: Service):
        return service.reputation(org_id.upper())

    return app


app = create_app()
