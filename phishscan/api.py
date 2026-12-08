"""FastAPI backend.  Run:  uvicorn phishscan.api:app --reload   then open http://127.0.0.1:8000/docs"""

from __future__ import annotations

from typing import Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from . import __version__
from .analyzer import analyze
from .report import to_html, to_markdown

MAX_URL = 2048

app = FastAPI(title="phishscan", version=__version__,
              description="Explainable phishing URL analysis: lexical, domain, SSL and reputation checks.")


class AnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=MAX_URL, examples=["http://paypal-login-verify.com/account"])
    online: bool = Field(False, description="Also run network checks (SSL certificate, domain age, reputation).")


def _run(url: str, online: bool):
    try:
        return analyze(url, online_checks=online)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/health")
def health():
    return {"status": "ok", "version": __version__}


@app.post("/api/v1/analyze")
def analyze_post(req: AnalyzeRequest):
    return _run(req.url, req.online).to_dict()


@app.get("/api/v1/analyze")
def analyze_get(url: str = Query(..., min_length=1, max_length=MAX_URL), online: bool = False):
    return _run(url, online).to_dict()


@app.get("/api/v1/report")
def report(url: str = Query(..., min_length=1, max_length=MAX_URL), online: bool = False,
           format: Literal["html", "markdown", "json"] = "html"):
    r = _run(url, online)
    if format == "json":
        return r.to_dict()
    if format == "markdown":
        return PlainTextResponse(to_markdown(r), media_type="text/markdown")
    return HTMLResponse(to_html(r))
