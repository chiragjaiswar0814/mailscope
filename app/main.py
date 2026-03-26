from __future__ import annotations

from contextlib import asynccontextmanager
import json
from pathlib import Path
from typing import Optional
from uuid import uuid4

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from .analysis import analyze_email
from .config import BASE_DIR, DB_PATH, INSTANCE_DIR, SECRET_KEY, UPLOADS_DIR
from .db import (
    CaseRecord,
    create_case,
    get_case,
    init_db,
    list_cases,
    common_suspicious_domains,
    risk_distribution,
    update_case_analysis,
    update_case_notes,
)
from .demo_seed import seed_demo_cases
from .utils import ensure_dir, safe_filename


@asynccontextmanager
async def lifespan(_app: FastAPI):
    ensure_dir(INSTANCE_DIR)
    ensure_dir(UPLOADS_DIR)
    if DB_PATH.parent:
        ensure_dir(DB_PATH.parent)
    init_db()
    seed_demo_cases()
    yield


app = FastAPI(title="MailScope", version="1.0.0", lifespan=lifespan)
app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY)

app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


def _flash(request: Request, level: str, message: str) -> None:
    request.session.setdefault("flashes", []).append({"level": level, "message": message})


def _consume_flashes(request: Request) -> list[dict[str, str]]:
    flashes = request.session.pop("flashes", [])
    return flashes if isinstance(flashes, list) else []


@app.get("/", response_class=HTMLResponse)
def index() -> RedirectResponse:
    return RedirectResponse(url="/dashboard", status_code=302)


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request) -> HTMLResponse:
    cases = list_cases(limit=8)
    high_risk = list_cases(limit=6, risk_level="high")
    common_domains = common_suspicious_domains(limit=8)
    dist = risk_distribution()
    total = sum(dist.values())

    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "request": request,
            "cases": cases,
            "high_risk": high_risk,
            "common_domains": common_domains,
            "risk_dist": dist,
            "total": total,
            "flashes": _consume_flashes(request),
        },
    )


@app.get("/cases", response_class=HTMLResponse)
def cases_list(request: Request, risk: Optional[str] = None) -> HTMLResponse:
    cases = list_cases(limit=200, risk_level=risk)
    return templates.TemplateResponse(
        request,
        "cases_list.html",
        {"request": request, "cases": cases, "risk": risk, "flashes": _consume_flashes(request)},
    )


@app.get("/cases/new", response_class=HTMLResponse)
def new_case(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "case_new.html",
        {"request": request, "flashes": _consume_flashes(request)},
    )


@app.post("/cases")
async def create_case_route(
    request: Request,
    label: str = Form(...),
    source_type: str = Form(...),
    analyst_notes: str = Form("") ,
    raw_headers: str = Form("") ,
    raw_body: str = Form("") ,
    eml_file: Optional[UploadFile] = File(None),
) -> RedirectResponse:
    label = (label or "").strip()
    if not label:
        _flash(request, "danger", "Case label is required.")
        return RedirectResponse(url="/cases/new", status_code=303)

    if source_type not in {"headers", "eml"}:
        _flash(request, "danger", "Invalid source type.")
        return RedirectResponse(url="/cases/new", status_code=303)

    upload_path: Optional[str] = None
    eml_bytes: Optional[bytes] = None

    if eml_file is not None and eml_file.filename:
        original_name = safe_filename(eml_file.filename)
        if not original_name.lower().endswith(".eml"):
            _flash(request, "danger", "Uploaded file must be a .eml.")
            return RedirectResponse(url="/cases/new", status_code=303)

        content = await eml_file.read()
        if content is None:
            _flash(request, "danger", "Upload was empty.")
            return RedirectResponse(url="/cases/new", status_code=303)

        max_bytes = 5 * 1024 * 1024
        if len(content) > max_bytes:
            _flash(request, "danger", "Upload is too large for local analysis (max 5 MB).")
            return RedirectResponse(url="/cases/new", status_code=303)

        fname = f"{uuid4().hex}_{original_name}"
        target = UPLOADS_DIR / fname
        target.write_bytes(content)
        upload_path = fname
        eml_bytes = content
    elif source_type == "eml":
        _flash(request, "danger", "For .eml analysis, please upload an .eml file.")
        return RedirectResponse(url="/cases/new", status_code=303)

    headers = (raw_headers or "").strip() or None
    body = (raw_body or "").strip() or None

    if source_type == "headers" and not headers:
        _flash(request, "danger", "For header-based analysis, please paste raw headers.")
        return RedirectResponse(url="/cases/new", status_code=303)

    out = analyze_email(raw_headers=headers, eml_bytes=eml_bytes, raw_body=body)

    case_id = create_case(
        label=label,
        source_type=source_type,
        raw_headers=headers,
        raw_body=body,
        upload_path=upload_path,
        analyst_notes=(analyst_notes or "").strip() or None,
        analysis=out.analysis,
        risk_score=out.risk_score,
        risk_level=out.risk_level,
        suspicious_domains=out.suspicious_domains,
    )

    _flash(request, "success", "Case created and analyzed.")
    return RedirectResponse(url=f"/cases/{case_id}", status_code=303)


@app.get("/cases/{case_id}", response_class=HTMLResponse)
def case_detail(request: Request, case_id: int) -> HTMLResponse:
    case = get_case(case_id)
    if not case:
        return templates.TemplateResponse(
            request,
            "error.html",
            {"request": request, "message": "Case not found.", "flashes": _consume_flashes(request)},
            status_code=404,
        )

    return templates.TemplateResponse(
        request,
        "case_detail.html",
        {"request": request, "case": case, "flashes": _consume_flashes(request)},
    )


@app.post("/cases/{case_id}/notes")
async def update_notes(request: Request, case_id: int, analyst_notes: str = Form("")) -> RedirectResponse:
    case = get_case(case_id)
    if not case:
        _flash(request, "danger", "Case not found.")
        return RedirectResponse(url="/cases", status_code=303)

    update_case_notes(case_id=case_id, analyst_notes=(analyst_notes or "").strip() or None)
    _flash(request, "success", "Notes updated.")
    return RedirectResponse(url=f"/cases/{case_id}", status_code=303)


@app.post("/cases/{case_id}/reanalyze")
async def reanalyze(request: Request, case_id: int) -> RedirectResponse:
    case = get_case(case_id)
    if not case:
        _flash(request, "danger", "Case not found.")
        return RedirectResponse(url="/cases", status_code=303)

    eml_bytes: Optional[bytes] = None
    if case.upload_path:
        p = UPLOADS_DIR / case.upload_path
        if p.exists():
            eml_bytes = p.read_bytes()

    out = analyze_email(raw_headers=case.raw_headers, eml_bytes=eml_bytes, raw_body=case.raw_body)
    update_case_analysis(
        case_id=case_id,
        analysis=out.analysis,
        risk_score=out.risk_score,
        risk_level=out.risk_level,
        suspicious_domains=out.suspicious_domains,
    )

    _flash(request, "success", "Case re-analyzed.")
    return RedirectResponse(url=f"/cases/{case_id}", status_code=303)


@app.get("/cases/{case_id}/report", response_class=HTMLResponse)
def report(request: Request, case_id: int) -> HTMLResponse:
    case = get_case(case_id)
    if not case:
        return templates.TemplateResponse(
            request,
            "error.html",
            {"request": request, "message": "Case not found.", "flashes": _consume_flashes(request)},
            status_code=404,
        )

    return templates.TemplateResponse(
        request,
        "report.html",
        {"request": request, "case": case, "flashes": _consume_flashes(request)},
    )


@app.get("/api/cases/{case_id}/analysis")
def case_analysis_json(case_id: int) -> dict:
    case = get_case(case_id)
    if not case:
        return {"error": "not_found"}
    return {
        "case_id": case.id,
        "label": case.label,
        "risk": {"score": case.risk_score, "level": case.risk_level},
        "analysis": case.analysis or {},
    }
