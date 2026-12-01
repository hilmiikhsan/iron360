"""Telegram MTProto client for threat-intel channel monitoring.

Uses Telethon to connect as a real Telegram user (not a bot) so we can
read public channels, search messages, and monitor threat-intel feeds
without needing admin/bot access to each channel.

Session files are persisted in DATA_DIR/telegram/ so re-auth is not
needed after a restart.
"""
from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any

from ..config import get_settings

log = logging.getLogger("iron360.telegram")


_client: Any | None = None
_phone_code_hash: str | None = None
_pending_phone: str | None = None


def _session_path() -> str:
    s = get_settings()
    return str(s.telegram_session_dir / "iron360_session")


async def _ensure_client():
    """Return the shared TelegramClient, creating it on first call."""
    global _client
    if _client is not None and _client.is_connected():
        return _client

    from telethon import TelegramClient

    s = get_settings()
    if not s.telegram_api_id or not s.telegram_api_hash:
        raise RuntimeError("TELEGRAM_API_ID and TELEGRAM_API_HASH must be set in .env")

    _client = TelegramClient(
        _session_path(),
        s.telegram_api_id,
        s.telegram_api_hash,
    )
    await _client.connect()
    return _client


async def status() -> dict:
    """Return current Telegram connection status."""
    s = get_settings()
    if not s.telegram_api_id or not s.telegram_api_hash:
        return {"configured": False, "connected": False}

    try:
        client = await _ensure_client()
        authorized = await client.is_user_authorized()
        return {"configured": True, "connected": authorized}
    except Exception as e:
        log.warning("Telegram status check failed: %s", e)
        return {"configured": True, "connected": False, "error": str(e)}


async def send_code(phone: str) -> dict:
    """Send a verification code to the given phone number."""
    global _phone_code_hash, _pending_phone

    client = await _ensure_client()
    from telethon.errors import FloodWaitError

    try:
        result = await client.send_code_request(phone)
        _phone_code_hash = result.phone_code_hash
        _pending_phone = phone
        log.info("Verification code sent to %s…%s", phone[:4], phone[-2:])
        return {"ok": True, "phone": phone}
    except FloodWaitError as e:
        return {"ok": False, "error": f"Rate limited — wait {e.seconds}s before retrying"}
    except Exception as e:
        return {"ok": False, "error": str(e)}


async def verify_code(phone: str, code: str, password: str | None = None) -> dict:
    """Verify the code sent to phone. If 2FA is on, password is required."""
    global _phone_code_hash, _pending_phone

    if not _phone_code_hash:
        return {"ok": False, "error": "No pending verification — call send_code first"}

    client = await _ensure_client()
    from telethon.errors import SessionPasswordNeededError, PhoneCodeInvalidError

    try:
        await client.sign_in(phone, code, phone_code_hash=_phone_code_hash)
        _phone_code_hash = None
        _pending_phone = None
        log.info("Telegram authenticated")
        return {"ok": True}
    except SessionPasswordNeededError:
        if password:
            try:
                await client.sign_in(password=password)
                _phone_code_hash = None
                _pending_phone = None
                return {"ok": True}
            except Exception as e:
                return {"ok": False, "error": f"2FA password wrong: {e}"}
        return {"ok": False, "needs_2fa": True, "error": "Account has 2FA — provide your Telegram password"}
    except PhoneCodeInvalidError:
        return {"ok": False, "error": "Invalid verification code"}
    except Exception as e:
        return {"ok": False, "error": str(e)}


async def disconnect() -> dict:
    """Log out and remove the session."""
    global _client, _phone_code_hash, _pending_phone
    try:
        if _client and _client.is_connected():
            await _client.log_out()
        _client = None
        _phone_code_hash = None
        _pending_phone = None
        session_file = Path(_session_path() + ".session")
        if session_file.exists():
            session_file.unlink()
        return {"ok": True}
    except Exception as e:
        _client = None
        return {"ok": False, "error": str(e)}


async def search_channels(query: str, limit: int = 20) -> list[dict]:
    """Search public Telegram channels/groups by keyword."""
    client = await _ensure_client()
    if not await client.is_user_authorized():
        raise RuntimeError("Not authenticated — connect Telegram first")

    from telethon.tl.functions.contacts import SearchRequest

    result = await client(SearchRequest(q=query, limit=limit))
    channels = []
    for chat in result.chats:
        channels.append({
            "id": chat.id,
            "title": getattr(chat, "title", None) or getattr(chat, "first_name", ""),
            "username": getattr(chat, "username", None),
            "participants_count": getattr(chat, "participants_count", None),
            "about": getattr(chat, "about", None) or "",
            "type": type(chat).__name__,
        })
    return channels


async def get_channel_messages(
    channel: str | int, limit: int = 50, keyword: str | None = None, offset_id: int = 0,
) -> list[dict]:
    """Fetch recent messages from a channel, optionally filtered by keyword."""
    client = await _ensure_client()
    if not await client.is_user_authorized():
        raise RuntimeError("Not authenticated — connect Telegram first")

    from telethon.tl.types import MessageMediaDocument, MessageMediaPhoto

    entity = await client.get_entity(channel)
    kwargs: dict[str, Any] = {"entity": entity, "limit": limit}
    if offset_id:
        kwargs["offset_id"] = offset_id
    if keyword:
        kwargs["search"] = keyword

    messages = []
    async for msg in client.iter_messages(**kwargs):
        media_type = None
        if msg.media:
            if isinstance(msg.media, MessageMediaPhoto):
                media_type = "photo"
            elif isinstance(msg.media, MessageMediaDocument):
                media_type = "document"
            else:
                media_type = "other"

        messages.append({
            "id": msg.id,
            "date": msg.date.isoformat() if msg.date else None,
            "text": msg.text or "",
            "sender_id": msg.sender_id,
            "views": msg.views,
            "forwards": msg.forwards,
            "media_type": media_type,
        })
    return messages


async def get_channel_info(channel: str | int) -> dict:
    """Get metadata about a channel."""
    client = await _ensure_client()
    if not await client.is_user_authorized():
        raise RuntimeError("Not authenticated — connect Telegram first")

    from telethon.tl.functions.channels import GetFullChannelRequest
    from telethon.tl.types import Channel

    entity = await client.get_entity(channel)
    info = {
        "id": entity.id,
        "title": getattr(entity, "title", None),
        "username": getattr(entity, "username", None),
        "type": type(entity).__name__,
    }
    if isinstance(entity, Channel):
        try:
            full = await client(GetFullChannelRequest(entity))
            info["about"] = full.full_chat.about or ""
            info["participants_count"] = full.full_chat.participants_count
            info["linked_chat_id"] = full.full_chat.linked_chat_id
        except Exception:
            pass
    return info
