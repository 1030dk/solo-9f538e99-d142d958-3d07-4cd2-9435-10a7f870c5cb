"""FastAPI application exposing the dual-egress routing precheck."""
from __future__ import annotations

from typing import Union

from fastapi import FastAPI, HTTPException
from fastapi.responses import RedirectResponse

from . import routing
from .models import BatchPrecheckRequest, BatchPrecheckResponse, PrecheckRequest, PrecheckResponse

app = FastAPI(
    title="Dual-Egress Routing Precheck",
    version="1.1.0",
    description=(
        "Counts how many (source, destination) address pairs change their "
        "forwarding result between two Linux IPv4 policy-routing snapshots. "
        "Submit the parsed JSON of `ip -j -4 rule show` and "
        "`ip -j -4 route show table all` (before and after the planned change) "
        "plus a source and destination IPv4 CIDR. The local table and rules "
        "pointing to it are ignored; computation is symbolic, so `/0` CIDRs "
        "are cheap. Unsupported features (multipath, fwmark selectors, "
        "non-unicast/throw/blackhole routes, ...) are rejected with HTTP 400. "
        "`POST /precheck/batch` shares one snapshot pair across 2..8 named "
        "ranges and returns one report or one range error per range, in "
        "submission order."
    ),
)


@app.get("/", include_in_schema=False)
def index() -> RedirectResponse:
    return RedirectResponse(url="/docs")


@app.get("/healthz", tags=["meta"])
def healthz() -> dict:
    return {"status": "ok"}


@app.post(
    "/precheck",
    response_model=Union[PrecheckResponse, BatchPrecheckResponse],
    tags=["precheck"],
    responses={
        200: {
            "description": (
                "Changed address pairs grouped by before/after result. If the "
                "request carried `ranges` instead of a single CIDR pair, a batch "
                "envelope with one report-or-error per range is returned."
            )
        },
        400: {"description": "Unsupported or invalid input"},
        422: {"description": "Request body does not match the schema"},
    },
)
def precheck(req: PrecheckRequest) -> dict:
    if req.ranges is not None:
        return _run_batch(req)
    try:
        return routing.run_precheck(
            req.source_cidr,
            req.destination_cidr,
            req.before.rules,
            req.before.routes,
            req.after.rules,
            req.after.routes,
        )
    except routing.UnsupportedInput as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _run_batch(req: BatchPrecheckRequest | PrecheckRequest) -> dict:
    try:
        return routing.run_batch_precheck(
            req.before.rules,
            req.before.routes,
            req.after.rules,
            req.after.routes,
            [r.model_dump() for r in req.ranges],
        )
    except routing.UnsupportedInput as exc:
        # Snapshot validation is shared: a bad snapshot fails every range.
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post(
    "/precheck/batch",
    response_model=BatchPrecheckResponse,
    tags=["precheck"],
    responses={
        200: {
            "description": (
                "One entry per submitted range, in submission order: either a "
                "report identical to POST /precheck for that range alone, or "
                "that range's own error"
            )
        },
        400: {"description": "Shared snapshot is unsupported or invalid (whole batch fails)"},
        422: {"description": "Request body does not match the schema"},
    },
)
def precheck_batch(req: BatchPrecheckRequest) -> dict:
    return _run_batch(req)
