"""PHANTOM FastAPI application exposing scan and attack map endpoints."""

from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel, Field, field_validator

from phantom.core.pipeline import assess_host
from phantom.core.scope import UnauthorizedTargetError, expand_targets
from phantom.modules.attackmap.graph import (
    build_attack_graph,
    export_cytoscape_json,
)
from phantom.modules.dossier.reporter import build_pdf_report
from phantom.modules.vulnintel.cache import NVDCache

DEFAULT_API_PORTS = [21, 22, 80, 135, 443, 445, 3306, 8080]

app = FastAPI(
    title="PHANTOM API",
    description="Attack Surface Intelligence and Vulnerability Assessment Platform",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    """Validated payload for launching an authorized PHANTOM assessment."""

    target: str = Field(..., min_length=1, max_length=255)
    ports: list[int] = Field(default_factory=lambda: list(DEFAULT_API_PORTS))
    timeout: float = Field(default=0.5, ge=0.1, le=5.0)
    asset_criticality: Literal["critical", "standard", "low"] = "standard"
    enable_vulnintel: bool = True

    @field_validator("ports")
    @classmethod
    def validate_ports(cls, value: list[int]) -> list[int]:
        if not value:
            raise ValueError("At least one port must be specified.")
        if len(value) > 100:
            raise ValueError("Maximum 100 ports allowed per API scan request.")
        for port in value:
            if not 1 <= port <= 65535:
                raise ValueError(f"Port {port} out of valid range (1-65535).")
        return value


@app.get("/api/health")
def health_check() -> dict:
    """Liveness check for the PHANTOM API server."""
    return {"status": "ok", "service": "PHANTOM"}


@app.post("/api/scan")
def run_scan(request: ScanRequest) -> dict:
    """Run an authorized end-to-end PHANTOM scan and return findings + attack map."""
    try:
        targets = expand_targets(request.target)
    except UnauthorizedTargetError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    cache = NVDCache() if request.enable_vulnintel else None
    host_reports = []
    for host in targets:
        assessment = assess_host(
            host=host,
            ports=request.ports,
            timeout=request.timeout,
            enable_vulnintel=request.enable_vulnintel,
            cache=cache,
            asset_criticality=request.asset_criticality,
        )
        attack_map = export_cytoscape_json(build_attack_graph(assessment))
        host_reports.append(
            {
                "assessment": assessment.to_dict(),
                "attack_map": attack_map,
            }
        )

    return {
        "target": request.target,
        "hosts": host_reports,
    }


@app.post("/api/report")
def generate_report(request: ScanRequest) -> Response:
    """Run an authorized scan on the target host and return a downloadable PDF dossier."""
    try:
        targets = expand_targets(request.target)
    except UnauthorizedTargetError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    cache = NVDCache() if request.enable_vulnintel else None
    assessment = assess_host(
        host=targets[0],
        ports=request.ports,
        timeout=request.timeout,
        enable_vulnintel=request.enable_vulnintel,
        cache=cache,
        asset_criticality=request.asset_criticality,
    )
    pdf_bytes = build_pdf_report(assessment)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="phantom-dossier.pdf"'},
    )
