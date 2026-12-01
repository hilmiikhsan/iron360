"""Unified threat-intel aggregator.

Queries multiple sources in parallel for a given indicator (IP, domain,
hash, keyword) and returns combined results. Each source degrades
gracefully — if a key is missing or the API errors, that source is
skipped and the rest still return.
"""
from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, AsyncGenerator

import httpx

from ..config import get_settings

log = logging.getLogger("iron360.threat_intel")

_TIMEOUT = 15


async def search(query: str, indicator_type: str | None = None, ai_analysis: bool = True) -> dict:
    """Run a unified threat-intel search across all configured sources.

    indicator_type: "ip", "domain", "hash", "keyword", or None (auto-detect).
    Returns {sources: [...], query, indicator_type, analysis}.
    """
    if not indicator_type:
        indicator_type = _detect_type(query)

    tasks = []
    source_names = []

    s = get_settings()

    if s.shodan_api_key and indicator_type in ("ip", "domain"):
        tasks.append(_query_shodan(query, s.shodan_api_key))
        source_names.append("shodan")

    if s.abuseipdb_api_key and indicator_type == "ip":
        tasks.append(_query_abuseipdb(query, s.abuseipdb_api_key))
        source_names.append("abuseipdb")

    if s.virustotal_api_key and indicator_type in ("ip", "domain", "hash", "url"):
        tasks.append(_query_virustotal(query, indicator_type, s.virustotal_api_key))
        source_names.append("virustotal")

    if s.greynoise_api_key and indicator_type == "ip":
        tasks.append(_query_greynoise(query, s.greynoise_api_key))
        source_names.append("greynoise")

    if s.otx_api_key and indicator_type in ("ip", "domain", "hash", "url"):
        tasks.append(_query_otx(query, indicator_type, s.otx_api_key))
        source_names.append("otx")

    if s.telegram_api_id and s.telegram_api_hash:
        tasks.append(_query_telegram(query))
        source_names.append("telegram")

    results = await asyncio.gather(*tasks, return_exceptions=True)

    sources = []
    for name, result in zip(source_names, results):
        if isinstance(result, Exception):
            log.warning("Threat-intel source %s failed: %s", name, result)
            sources.append({"source": name, "status": "error", "error": str(result), "data": None})
        else:
            sources.append({"source": name, "status": "ok", "data": result})

    output: dict[str, Any] = {"query": query, "indicator_type": indicator_type, "sources": sources}

    if ai_analysis and s.ai_live:
        try:
            analysis = await _ai_analyze(query, indicator_type, sources)
            output["analysis"] = analysis
        except Exception as e:
            log.warning("AI analysis failed: %s", e)
            output["analysis"] = {"error": str(e)}

    return output


async def _ai_analyze(query: str, indicator_type: str, sources: list[dict]) -> dict:
    """Send aggregated threat-intel data to Claude for analysis."""
    import json

    from .llm import make_client

    s = get_settings()

    source_summary = []
    for src in sources:
        if src["status"] == "ok" and src["data"]:
            source_summary.append(f"### {src['source'].upper()}\n{json.dumps(src['data'], default=str, indent=2)}")

    if not source_summary:
        return {"threat_level": "unknown", "summary": "No data available from any source.", "findings": [], "recommendations": []}

    prompt = f"""You are Iron360's threat intelligence AI analyst. Analyze the following aggregated threat-intel data for the indicator and provide a structured assessment.

Indicator: {query}
Type: {indicator_type}

Data from sources:
{"".join(source_summary)}

Respond ONLY with valid JSON (no markdown, no code fences) in this exact structure:
{{
  "threat_level": "critical|high|medium|low|clean",
  "confidence": 0-100,
  "summary": "2-3 sentence executive summary in Bahasa Indonesia",
  "findings": [
    {{"finding": "specific finding text", "severity": "critical|high|medium|low|info", "source": "source name"}}
  ],
  "correlations": ["cross-source correlation insights"],
  "recommendations": ["actionable recommendation in Bahasa Indonesia"],
  "iocs": ["extracted IOCs if any: IPs, domains, hashes, CVEs"]
}}

Rules:
- Be specific and factual, only state what the data shows
- Correlate findings across sources (e.g. open ports + high abuse score = higher risk)
- Findings max 8, recommendations max 5
- threat_level is based on overall risk: critical = active threat/exploitation, high = known malicious, medium = suspicious indicators, low = minor concerns, clean = no threats found
- Write summary and recommendations in Bahasa Indonesia"""

    client = make_client()
    loop = asyncio.get_running_loop()
    resp = await loop.run_in_executor(None, lambda: client.messages.create(
        model=s.ai_model,
        max_tokens=2048,
        messages=[{"role": "user", "content": prompt}],
    ))

    text = ""
    for block in resp.content:
        if block.type == "text":
            text = block.text
            break

    text = text.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[1] if "\n" in text else text[3:]
        if text.endswith("```"):
            text = text[:-3]
        text = text.strip()

    import json as _json
    return _json.loads(text)


async def search_stream(query: str, indicator_type: str | None = None) -> AsyncGenerator[dict, None]:
    """Streaming version of search — yields SSE-ready dicts as each source completes.

    Event types:
      start       — search started, indicator detected
      source_start — querying a source
      source_done  — source returned data (or error)
      ai_start    — AI analysis beginning
      ai_token    — streaming AI text token
      analysis    — final parsed AI JSON
      done        — all done
    """
    if not indicator_type:
        indicator_type = _detect_type(query)

    yield {"type": "start", "query": query, "indicator_type": indicator_type}

    s = get_settings()

    # Build source tasks
    source_tasks: list[tuple[str, Any]] = []
    if s.shodan_api_key and indicator_type in ("ip", "domain"):
        source_tasks.append(("shodan", _query_shodan(query, s.shodan_api_key)))
    if s.abuseipdb_api_key and indicator_type == "ip":
        source_tasks.append(("abuseipdb", _query_abuseipdb(query, s.abuseipdb_api_key)))
    if s.virustotal_api_key and indicator_type in ("ip", "domain", "hash", "url"):
        source_tasks.append(("virustotal", _query_virustotal(query, indicator_type, s.virustotal_api_key)))
    if s.greynoise_api_key and indicator_type == "ip":
        source_tasks.append(("greynoise", _query_greynoise(query, s.greynoise_api_key)))
    if s.otx_api_key and indicator_type in ("ip", "domain", "hash", "url"):
        source_tasks.append(("otx", _query_otx(query, indicator_type, s.otx_api_key)))
    if s.telegram_api_id and s.telegram_api_hash:
        source_tasks.append(("telegram", _query_telegram(query)))

    # Run all sources in parallel, yield each as it completes
    for name, _ in source_tasks:
        yield {"type": "source_start", "source": name}

    async def run_one(name: str, coro) -> tuple[str, Any]:
        try:
            result = await coro
            return name, {"status": "ok", "data": result}
        except Exception as e:
            return name, {"status": "error", "error": str(e), "data": None}

    pending = {asyncio.ensure_future(run_one(n, c)): n for n, c in source_tasks}
    sources_done: list[dict] = []

    while pending:
        done_set, _ = await asyncio.wait(pending.keys(), return_when=asyncio.FIRST_COMPLETED)
        for fut in done_set:
            del pending[fut]
            name, result = fut.result()
            sources_done.append({"source": name, **result})
            yield {"type": "source_done", "source": name, "status": result["status"],
                   "data": result.get("data"), "error": result.get("error")}

    # AI streaming analysis
    if not s.ai_live:
        yield {"type": "done"}
        return

    source_summary = []
    for src in sources_done:
        if src["status"] == "ok" and src.get("data"):
            source_summary.append(f"### {src['source'].upper()}\n{json.dumps(src['data'], default=str, indent=2)}")

    if not source_summary:
        yield {"type": "analysis", "data": {"threat_level": "unknown", "summary": "No data from any source.", "findings": [], "recommendations": []}}
        yield {"type": "done"}
        return

    yield {"type": "ai_start", "text": f"Analyzing {len(source_summary)} source(s) with AI…"}

    prompt = f"""You are Iron360's threat intelligence AI analyst. Analyze the following aggregated threat-intel data for the indicator and provide a structured assessment.

Indicator: {query}
Type: {indicator_type}

Data from sources:
{"".join(source_summary)}

Respond ONLY with valid JSON (no markdown, no code fences) in this exact structure:
{{
  "threat_level": "critical|high|medium|low|clean",
  "confidence": 0-100,
  "summary": "2-3 sentence executive summary in Bahasa Indonesia",
  "findings": [
    {{"finding": "specific finding text", "severity": "critical|high|medium|low|info", "source": "source name"}}
  ],
  "correlations": ["cross-source correlation insights"],
  "recommendations": ["actionable recommendation in Bahasa Indonesia"],
  "iocs": ["extracted IOCs if any: IPs, domains, hashes, CVEs"]
}}

Rules:
- Be specific and factual, only state what the data shows
- Correlate findings across sources
- Findings max 8, recommendations max 5
- threat_level: critical=active threat, high=known malicious, medium=suspicious, low=minor, clean=no threats
- Write summary and recommendations in Bahasa Indonesia"""

    try:
        from .llm import make_client
        client = make_client()
        loop = asyncio.get_running_loop()

        # Stream tokens via Anthropic streaming API
        full_text = ""
        def _stream_sync():
            nonlocal full_text
            tokens = []
            with client.messages.stream(
                model=s.ai_model,
                max_tokens=2048,
                messages=[{"role": "user", "content": prompt}],
            ) as stream:
                for text in stream.text_stream:
                    tokens.append(text)
                    full_text += text
            return tokens

        # Run streaming in executor, collect tokens
        import queue as _queue
        token_queue: _queue.Queue = _queue.Queue()
        done_flag = asyncio.Event()

        def _stream_worker():
            try:
                with client.messages.stream(
                    model=s.ai_model,
                    max_tokens=2048,
                    messages=[{"role": "user", "content": prompt}],
                ) as stream:
                    for text in stream.text_stream:
                        token_queue.put(("token", text))
                token_queue.put(("done", None))
            except Exception as e:
                token_queue.put(("error", str(e)))

        import threading
        t = threading.Thread(target=_stream_worker, daemon=True)
        t.start()

        ai_text = ""
        while True:
            try:
                kind, val = await loop.run_in_executor(None, lambda: token_queue.get(timeout=30))
            except Exception:
                break
            if kind == "done":
                break
            if kind == "error":
                yield {"type": "ai_error", "text": val}
                yield {"type": "done"}
                return
            if kind == "token":
                ai_text += val
                yield {"type": "ai_token", "text": val}

        # Parse final JSON
        text = ai_text.strip()
        if text.startswith("```"):
            text = text.split("\n", 1)[1] if "\n" in text else text[3:]
            if text.endswith("```"):
                text = text[:-3]
            text = text.strip()
        start, end = text.find("{"), text.rfind("}")
        if start != -1 and end != -1:
            analysis = json.loads(text[start:end + 1])
        else:
            analysis = {"threat_level": "unknown", "summary": ai_text[:500], "findings": [], "recommendations": []}
        yield {"type": "analysis", "data": analysis}

    except Exception as e:
        log.warning("AI stream failed: %s", e)
        yield {"type": "ai_error", "text": str(e)}

    yield {"type": "done"}


def available_sources() -> list[dict]:
    """Return which threat-intel sources are configured."""
    s = get_settings()
    return [
        {"name": "shodan", "configured": bool(s.shodan_api_key)},
        {"name": "abuseipdb", "configured": bool(s.abuseipdb_api_key)},
        {"name": "virustotal", "configured": bool(s.virustotal_api_key)},
        {"name": "greynoise", "configured": bool(s.greynoise_api_key)},
        {"name": "otx", "configured": bool(s.otx_api_key)},
        {"name": "telegram", "configured": bool(s.telegram_api_id and s.telegram_api_hash)},
    ]


def _detect_type(query: str) -> str:
    import re
    q = query.strip()
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", q):
        return "ip"
    if re.match(r"^[a-fA-F0-9]{32}$", q) or re.match(r"^[a-fA-F0-9]{40}$", q) or re.match(r"^[a-fA-F0-9]{64}$", q):
        return "hash"
    if re.match(r"^https?://", q):
        return "url"
    if re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]*\.)+[a-zA-Z]{2,}$", q):
        return "domain"
    return "keyword"


# ---- Shodan ----

async def _query_shodan(query: str, api_key: str) -> dict:
    async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
        r = await c.get(f"https://api.shodan.io/shodan/host/{query}", params={"key": api_key})
        if r.status_code == 404:
            return {"found": False}
        r.raise_for_status()
        d = r.json()
        return {
            "found": True,
            "ip": d.get("ip_str"),
            "org": d.get("org"),
            "os": d.get("os"),
            "ports": d.get("ports", []),
            "hostnames": d.get("hostnames", []),
            "vulns": d.get("vulns", []),
            "last_update": d.get("last_update"),
            "country": d.get("country_name"),
            "city": d.get("city"),
            "isp": d.get("isp"),
            "services": [
                {"port": s.get("port"), "transport": s.get("transport"),
                 "product": s.get("product"), "version": s.get("version"),
                 "banner": (s.get("data") or "")[:200]}
                for s in (d.get("data") or [])[:10]
            ],
        }


# ---- AbuseIPDB ----

async def _query_abuseipdb(ip: str, api_key: str) -> dict:
    async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
        r = await c.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""},
            headers={"Key": api_key, "Accept": "application/json"},
        )
        r.raise_for_status()
        d = r.json().get("data", {})
        return {
            "ip": d.get("ipAddress"),
            "abuse_score": d.get("abuseConfidenceScore"),
            "total_reports": d.get("totalReports"),
            "country": d.get("countryCode"),
            "isp": d.get("isp"),
            "domain": d.get("domain"),
            "is_tor": d.get("isTor"),
            "is_whitelisted": d.get("isWhitelisted"),
            "last_reported": d.get("lastReportedAt"),
            "usage_type": d.get("usageType"),
            "recent_reports": [
                {"date": rp.get("reportedAt"), "categories": rp.get("categories"),
                 "comment": (rp.get("comment") or "")[:150]}
                for rp in (d.get("reports") or [])[:5]
            ],
        }


# ---- VirusTotal ----

async def _query_virustotal(query: str, qtype: str, api_key: str) -> dict:
    vt_type = {"ip": "ip_addresses", "domain": "domains", "hash": "files", "url": "urls"}[qtype]
    if qtype == "url":
        import base64
        query = base64.urlsafe_b64encode(query.encode()).decode().rstrip("=")

    async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
        r = await c.get(
            f"https://www.virustotal.com/api/v3/{vt_type}/{query}",
            headers={"x-apikey": api_key},
        )
        if r.status_code == 404:
            return {"found": False}
        r.raise_for_status()
        attrs = r.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {
            "found": True,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": attrs.get("reputation"),
            "tags": attrs.get("tags", [])[:10],
            "last_analysis_date": attrs.get("last_analysis_date"),
            "as_owner": attrs.get("as_owner"),
            "country": attrs.get("country"),
        }


# ---- GreyNoise ----

async def _query_greynoise(ip: str, api_key: str) -> dict:
    async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
        r = await c.get(
            f"https://api.greynoise.io/v3/community/{ip}",
            headers={"key": api_key, "Accept": "application/json"},
        )
        if r.status_code == 404:
            return {"found": False}
        r.raise_for_status()
        d = r.json()
        return {
            "found": True,
            "ip": d.get("ip"),
            "noise": d.get("noise"),
            "riot": d.get("riot"),
            "classification": d.get("classification"),
            "name": d.get("name"),
            "link": d.get("link"),
            "last_seen": d.get("last_seen"),
            "message": d.get("message"),
        }


# ---- OTX AlienVault ----

async def _query_otx(query: str, qtype: str, api_key: str) -> dict:
    otx_section = {"ip": f"indicators/IPv4/{query}/general",
                   "domain": f"indicators/domain/{query}/general",
                   "hash": f"indicators/file/{query}/general",
                   "url": f"indicators/url/{query}/general"}[qtype]

    async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
        r = await c.get(
            f"https://otx.alienvault.com/api/v1/{otx_section}",
            headers={"X-OTX-API-KEY": api_key},
        )
        if r.status_code == 404:
            return {"found": False}
        r.raise_for_status()
        d = r.json()
        pulses = d.get("pulse_info", {})
        return {
            "found": True,
            "pulse_count": pulses.get("count", 0),
            "pulses": [
                {"name": p.get("name"), "description": (p.get("description") or "")[:200],
                 "created": p.get("created"), "tags": p.get("tags", [])[:5],
                 "adversary": p.get("adversary")}
                for p in (pulses.get("pulses") or [])[:5]
            ],
            "country": d.get("country_name"),
            "reputation": d.get("reputation"),
            "validation": d.get("validation", []),
        }


# ---- Telegram (keyword search across public channels) ----

async def _query_telegram(query: str) -> dict:
    from . import telegram_intel
    try:
        st = await telegram_intel.status()
        if not st.get("connected"):
            return {"connected": False, "results": []}
        channels = await telegram_intel.search_channels(query, limit=5)
        return {"connected": True, "channels_found": len(channels), "channels": channels}
    except Exception as e:
        return {"connected": False, "error": str(e), "results": []}
