from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.custody import pin_evidence_item, verify_case_custody_chain
from app.database import InvestigationCase, SessionLocal, get_db, init_db
from app.forensics.timeline_hunt import (
    decode_and_defang_scratchpad,
    hunt_fleet_blast_radius,
)
from app.intel.ip_whois import lookup_ip_ownership
from app.security import AppSecHardeningMiddleware
from app.service import (
    activate_case,
    bootstrap_cases,
    build_workbench_payload,
    create_tuning_rule,
    delete_tuning_rule,
    execute_containment_action,
    export_case_package,
    ingest_custom_case,
    list_rules_with_status,
    reset_single_case,
    toggle_rule,
    update_case_disposition,
)


def bootstrap() -> None:
    init_db()
    with SessionLocal() as db:
        bootstrap_cases(db)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncGenerator[None]:
    bootstrap()
    yield


_is_prod = settings.env.lower() == "production"
app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    lifespan=lifespan,
    docs_url=None if _is_prod else "/docs",
    redoc_url=None if _is_prod else "/redoc",
    openapi_url=None if _is_prod else "/openapi.json",
)

app.add_middleware(AppSecHardeningMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.cors_origins.split(",") if o.strip()],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class PinEvidenceRequest(BaseModel):
    artifact_type: str = Field(min_length=2, max_length=48)
    label: str = Field(min_length=2, max_length=220)
    content_excerpt: str = Field(min_length=1, max_length=20_000)
    pinned_by: str = Field(default="analyst.soc@acme.io", min_length=3, max_length=120)
    note: str = Field(default="", max_length=2_000)


class ContainmentRequest(BaseModel):
    action_type: str = Field(min_length=3, max_length=64)
    target: str = Field(min_length=2, max_length=260)
    actor: str = Field(default="analyst.soc@acme.io", min_length=3, max_length=120)


class DispositionRequest(BaseModel):
    status: str | None = Field(default=None, max_length=32)
    disposition: str | None = Field(default=None, max_length=48)
    analyst_notes: str | None = Field(default=None, max_length=8_000)


class CreateTuningRuleRequest(BaseModel):
    rule_id: str = Field(min_length=3, max_length=32)
    scope_field: str = Field(min_length=3, max_length=48)
    scope_value: str = Field(min_length=1, max_length=260)
    justification: str = Field(min_length=1, max_length=1_000)
    expires_in_days: int | None = Field(default=None, ge=1, le=90)
    created_by: str = Field(default="analyst.soc@acme.io", min_length=3, max_length=120)


class RuleToggleRequest(BaseModel):
    enabled: bool


class ScratchpadRequest(BaseModel):
    raw_text: str = Field(max_length=100_000)


class CustomIngestRequest(BaseModel):
    title: str = Field(default="Analyst Imported Investigation", max_length=220)
    host_name: str = Field(default="WKSTN-IMPORT-01", max_length=120)
    affected_user: str = Field(default="ACME\\reported.user", max_length=140)
    raw_eml: str = Field(default="", max_length=2_000_000)
    edr_payload: str | list[dict[str, Any]] | None = None


DbSession = Annotated[Session, Depends(get_db)]


@app.get("/api/v1/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "casebook"}


@app.get("/api/v1/workbench")
def get_workbench(db: DbSession) -> dict[str, Any]:
    return build_workbench_payload(db)


@app.post("/api/v1/cases/{slug}/activate")
def post_activate_case(slug: str, db: DbSession) -> dict[str, Any]:
    try:
        return activate_case(db, slug)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/v1/cases/{slug}/reset")
def post_reset_case(slug: str, db: DbSession) -> dict[str, Any]:
    try:
        return reset_single_case(db, slug)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/cases/{slug}/pin-evidence")
def post_pin_evidence(
    slug: str, payload: PinEvidenceRequest, request: Request, db: DbSession
) -> dict[str, Any]:
    actor = getattr(request.state, "authenticated_principal", None) or payload.pinned_by
    pin_evidence_item(
        db,
        case_slug=slug,
        artifact_type=payload.artifact_type,
        label=payload.label,
        content_excerpt=payload.content_excerpt,
        pinned_by=actor,
        note=payload.note,
    )
    db.commit()
    return build_workbench_payload(db)


@app.get("/api/v1/cases/{slug}/verify-custody")
def get_verify_custody(slug: str, db: DbSession) -> dict[str, Any]:
    return verify_case_custody_chain(db, slug)


@app.post("/api/v1/cases/{slug}/contain")
def post_contain_case(
    slug: str, payload: ContainmentRequest, request: Request, db: DbSession
) -> dict[str, Any]:
    actor = getattr(request.state, "authenticated_principal", None) or payload.actor
    try:
        return execute_containment_action(
            db,
            slug=slug,
            action_type=payload.action_type,
            target=payload.target,
            actor=actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.patch("/api/v1/cases/{slug}/disposition")
def patch_case_disposition(
    slug: str, payload: DispositionRequest, db: DbSession
) -> dict[str, Any]:
    try:
        return update_case_disposition(
            db,
            slug=slug,
            status=payload.status,
            disposition=payload.disposition,
            analyst_notes=payload.analyst_notes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/tuning-rules")
def post_tuning_rule(
    payload: CreateTuningRuleRequest, request: Request, db: DbSession
) -> dict[str, Any]:
    creator = getattr(request.state, "authenticated_principal", None) or payload.created_by
    try:
        return create_tuning_rule(
            db,
            rule_id=payload.rule_id,
            scope_field=payload.scope_field,
            scope_value=payload.scope_value,
            justification=payload.justification,
            expires_in_days=payload.expires_in_days,
            created_by=creator,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/v1/tuning-rules/{rule_db_id}")
def remove_tuning_rule(rule_db_id: int, db: DbSession) -> dict[str, Any]:
    return delete_tuning_rule(db, rule_db_id)


@app.post("/api/v1/ingest")
def post_ingest_case(
    payload: CustomIngestRequest, db: DbSession
) -> dict[str, Any]:
    try:
        return ingest_custom_case(
            db,
            title=payload.title,
            host_name=payload.host_name,
            affected_user=payload.affected_user,
            raw_eml=payload.raw_eml,
            edr_payload=payload.edr_payload,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/v1/rules")
def get_rules(db: DbSession) -> list[dict[str, Any]]:
    return list_rules_with_status(db)


@app.patch("/api/v1/rules/{rule_id}/toggle")
def patch_toggle_rule(
    rule_id: str, payload: RuleToggleRequest, db: DbSession
) -> dict[str, Any]:
    try:
        return toggle_rule(db, rule_id, payload.enabled)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/v1/intel/ip/{ip_address}")
def get_ip_intelligence(ip_address: str) -> dict[str, Any]:
    try:
        return lookup_ip_ownership(ip_address)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/v1/hunt")
def get_fleet_hunt(
    db: DbSession, indicator: str, active_slug: str = ""
) -> dict[str, Any]:
    rows = [
        {
            "slug": c.slug,
            "case_number": c.case_number,
            "title": c.title,
            "host_name": c.host_name,
            "raw_eml": c.raw_eml,
            "edr_events_json": c.edr_events_json,
        }
        for c in db.scalars(select(InvestigationCase))
    ]
    return hunt_fleet_blast_radius(
        indicator=indicator,
        all_case_rows=rows,
        active_slug=active_slug,
    )


@app.post("/api/v1/scratchpad/decode")
def post_scratchpad_decode(payload: ScratchpadRequest) -> dict[str, Any]:
    try:
        return decode_and_defang_scratchpad(payload.raw_text)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/v1/cases/{slug}/export")
def get_case_export(slug: str, db: DbSession) -> dict[str, Any]:
    try:
        return export_case_package(db, slug)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if FRONTEND_DIST.exists():
    resolved_dist = FRONTEND_DIST.resolve()
    assets_dir = resolved_dist / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str) -> FileResponse:
        if full_path:
            candidate = (resolved_dist / full_path).resolve()
            if (
                candidate.is_relative_to(resolved_dist)
                and candidate.is_file()
                and not any(p.startswith(".") for p in candidate.relative_to(resolved_dist).parts)
            ):
                return FileResponse(candidate)
        return FileResponse(resolved_dist / "index.html")
