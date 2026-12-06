from __future__ import annotations

import os
import re
from pathlib import Path

from auditor.mempool import MempoolClient, MempoolError
from auditor.scanner import ScanManager, ScanOptions
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(
    title="Pubkey Auditor",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
manager = ScanManager()


class ScanRequest(BaseModel):
    descriptor: str = Field(min_length=1, max_length=20_000)
    gap_limit: int = Field(default=20, ge=1, le=100)
    max_index: int = Field(default=1000, ge=20, le=10_000)
    include_change: bool = True
    bare_type: str = "auto"
    strict_key_hiding: bool = False

    @field_validator("bare_type")
    @classmethod
    def valid_type(cls, value: str) -> str:
        if value not in {"auto", "wpkh", "sh-wpkh", "pkh", "tr"}:
            raise ValueError("Unknown address type")
        return value


@app.middleware("http")
async def privacy_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    )
    return response


@app.get("/api/health")
def health():
    return {"status": "ok", "version": "0.1.0"}


@app.get("/api/connection")
def connection():
    try:
        with MempoolClient(timeout=10, max_retries=1) as client:
            height = client.tip_height()
        return {"connected": True, "tip_height": height, "network": "mainnet"}
    except MempoolError as exc:
        return JSONResponse(
            status_code=503,
            content={
                "connected": False,
                "error": str(exc),
                "help": "Install and open the Mempool app on your Umbrel, then wait for it to finish syncing.",
            },
        )


@app.post("/api/scan")
def start_scan(payload: ScanRequest):
    try:
        options = ScanOptions(
            gap_limit=payload.gap_limit,
            max_index=payload.max_index,
            include_change=payload.include_change,
            bare_type=payload.bare_type,
            strict_key_hiding=payload.strict_key_hiding,
        )
        job = manager.create(payload.descriptor.strip(), options)
        return {"id": job.id, "status": job.status}
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)})
    except Exception:  # noqa: BLE001 - never expose internals to the browser
        return JSONResponse(
            status_code=500,
            content={"error": "The scan could not be started. Check that your descriptor or xpub is valid."},
        )


@app.get("/api/scan/{job_id}")
def scan_status(job_id: str):
    if not re.fullmatch(r"[a-f0-9]{32}", job_id):
        return JSONResponse(status_code=404, content={"error": "Scan not found"})
    job = manager.get(job_id)
    if job is None:
        return JSONResponse(status_code=404, content={"error": "Scan not found or expired"})
    return job.public()


@app.delete("/api/scan/{job_id}")
def forget_scan(job_id: str):
    if not re.fullmatch(r"[a-f0-9]{32}", job_id):
        return JSONResponse(status_code=404, content={"error": "Scan not found"})
    return {"deleted": manager.delete(job_id)}


@app.get("/")
def index():
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="static")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "3000")),
        access_log=False,
        log_level="warning",
    )