"""Telegram threat-intel integration endpoints.

Handles Telegram authentication (MTProto via Telethon) and channel
monitoring for threat intelligence gathering.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from ..engine import telegram_intel
from ..models import User
from ..security import get_current_user

router = APIRouter(prefix="/api/telegram", tags=["telegram"])


class SendCodeReq(BaseModel):
    phone: str


class VerifyCodeReq(BaseModel):
    phone: str
    code: str
    password: str | None = None


class ChannelQuery(BaseModel):
    channel: str
    limit: int = 50
    keyword: str | None = None
    offset_id: int = 0


@router.get("/status")
async def tg_status(user: User = Depends(get_current_user)):
    return await telegram_intel.status()


@router.post("/auth/send-code")
async def tg_send_code(body: SendCodeReq, user: User = Depends(get_current_user)):
    result = await telegram_intel.send_code(body.phone)
    if not result["ok"]:
        raise HTTPException(status_code=400, detail=result.get("error", "Failed"))
    return result


@router.post("/auth/verify")
async def tg_verify(body: VerifyCodeReq, user: User = Depends(get_current_user)):
    result = await telegram_intel.verify_code(body.phone, body.code, body.password)
    if not result["ok"] and not result.get("needs_2fa"):
        raise HTTPException(status_code=400, detail=result.get("error", "Verification failed"))
    return result


@router.post("/auth/disconnect")
async def tg_disconnect(user: User = Depends(get_current_user)):
    return await telegram_intel.disconnect()


@router.get("/channels/search")
async def tg_search_channels(q: str, limit: int = 20, user: User = Depends(get_current_user)):
    try:
        return await telegram_intel.search_channels(q, limit)
    except RuntimeError as e:
        raise HTTPException(status_code=401, detail=str(e))


@router.get("/channels/info/{channel}")
async def tg_channel_info(channel: str, user: User = Depends(get_current_user)):
    try:
        return await telegram_intel.get_channel_info(channel)
    except RuntimeError as e:
        raise HTTPException(status_code=401, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/channels/messages/{channel}")
async def tg_channel_messages(
    channel: str, limit: int = 50, keyword: str | None = None,
    offset_id: int = 0, user: User = Depends(get_current_user),
):
    try:
        return await telegram_intel.get_channel_messages(channel, limit, keyword, offset_id)
    except RuntimeError as e:
        raise HTTPException(status_code=401, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))
