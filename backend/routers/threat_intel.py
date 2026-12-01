"""Unified threat-intel search endpoints.

Aggregates results from Shodan, AbuseIPDB, VirusTotal, GreyNoise,
OTX AlienVault, and Telegram in a single query.
"""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse

from ..engine import threat_intel
from ..models import User
from ..security import get_current_user

router = APIRouter(prefix="/api/threat-intel", tags=["threat-intel"])


@router.get("/search")
async def ti_search(
    q: str = Query(..., min_length=1),
    type: str | None = Query(None, regex="^(ip|domain|hash|url|keyword)$"),
    user: User = Depends(get_current_user),
):
    return await threat_intel.search(q, type)


@router.get("/stream")
async def ti_stream(
    q: str = Query(..., min_length=1),
    type: str | None = Query(None, regex="^(ip|domain|hash|url|keyword)$"),
    user: User = Depends(get_current_user),
):
    """SSE endpoint — streams search events as each source completes + AI analysis tokens."""
    async def _event_generator():
        try:
            async for event in threat_intel.search_stream(q, type):
                data = json.dumps(event, default=str)
                yield f"data: {data}\n\n"
        except Exception as e:
            yield f"data: {json.dumps({'type': 'error', 'text': str(e)})}\n\n"
            yield f"data: {json.dumps({'type': 'done'})}\n\n"

    return StreamingResponse(
        _event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "CF-No-Buffer": "1",
        },
    )


@router.get("/sources")
async def ti_sources(user: User = Depends(get_current_user)):
    return threat_intel.available_sources()
