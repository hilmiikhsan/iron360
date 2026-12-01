# Iron360 — Offensive AI Console

AI-assisted Vulnerability Assessment & Penetration Testing console with integrated
Threat Intelligence, Domain Health monitoring, Dark Web crawling, and SIEM log analysis.

> **Authorized use only.** Iron360 is for lab practice (TryHackMe/HTB) and
> NDA/SOW-bound client engagements. Every assessment is scoped to a single authorized
> target; the executor refuses any host outside the engagement scope.

---

## Modules

| Module | Status | Description |
|---|---|---|
| **AI Pentest** | ✅ Live | Agentic VA/PT loop — plan → act → observe → decide |
| **Threat Intel** | ✅ Live | Unified IOC search across 6 sources with AI analysis |
| **Domain Health** | ✅ Live | DNS, SSL, headers, SPF/DMARC checks |
| **Dark Web** | ✅ Live | Tor/onion threat monitoring |
| **SIEM Log** | ✅ Live | Log ingestion and correlation |
| **Reports** | ✅ Live | VAPT-template report generation |
| **Findings** | ✅ Live | Finding management with confidence scoring |
| **Scheduled Scans** | ✅ Live | Cron-based recurring scan automation |
| **Knowledge Base** | ✅ Live | RAG reference registry for the AI engine |
| **Vuln Trending** | ✅ Live | CVE trending and CPHunter integration |
| **Audit Log** | ✅ Live | Full action trail |

---

## Architecture

```
Browser SPA (frontend/)
   │  REST + SSE + WebSocket  (JWT auth)
   ▼
FastAPI (backend/)
   ├─ routers/
   │    ├─ auth.py            JWT login/logout/blacklist
   │    ├─ targets.py         Target workspace CRUD
   │    ├─ scans.py           Scan lifecycle (start/stop/events)
   │    ├─ findings.py        Finding CRUD + validation states
   │    ├─ threat_intel.py    Unified IOC search + SSE stream endpoint
   │    ├─ telegram.py        Telegram auth flow + channel search
   │    ├─ reports.py         Report generation
   │    ├─ modules.py         Domain Health / Dark Web / SIEM modules
   │    ├─ schedules.py       Cron scheduler
   │    ├─ audit.py           Audit trail
   │    └─ meta.py            Status / healthz
   │
   ├─ engine/
   │    ├─ scope.py           Scope enforcement (core safety invariant)
   │    ├─ tools.py           Tool allowlist (nmap, nuclei, httpx, ffuf, sqlmap…)
   │    ├─ executor.py        ONLY place a tool is spawned (no shell, sanitized argv)
   │    ├─ orchestrator.py    Agentic loop: plan → act → observe → decide (+ anti-FP)
   │    ├─ runner.py          Background scan thread + live event bus
   │    ├─ skill_loader.py    Dynamic skill injection from 520-skill knowledge base
   │    ├─ threat_intel.py    Parallel IOC search (Shodan/AbuseIPDB/VT/GreyNoise/OTX/TG)
   │    ├─ telegram_intel.py  Telegram channel threat monitoring
   │    ├─ knowledge.py       RAG reference registry
   │    ├─ scheduler.py       Background cron scheduler
   │    ├─ cphunter_bridge.py CPHunter CVE exploit module bridge
   │    └─ llm.py             Anthropic API wrapper (streaming + tool use)
   │
   └─ SQLite (data/)
```

**The AI is a co-pilot, not a shell.** The LLM only *requests* allowlisted tools; the
executor validates scope + sanitizes arguments before spawning anything. Findings carry
a confidence score and a validation state (`confirmed / likely / needs_review /
false_positive`) — human validation is always the final gate.

---

## Threat Intelligence

Unified IOC search across 6 sources in parallel with real-time SSE streaming.
Each source streams results live as it completes; AI analysis follows token-by-token.

| Source | Types | Key required |
|---|---|---|
| **Shodan** | IP, domain | `SHODAN_API_KEY` |
| **AbuseIPDB** | IP | `ABUSEIPDB_API_KEY` |
| **VirusTotal** | IP, domain, hash, URL | `VIRUSTOTAL_API_KEY` |
| **GreyNoise** | IP | `GREYNOISE_API_KEY` |
| **OTX AlienVault** | IP, domain, hash, URL | `OTX_API_KEY` |
| **Telegram** | keyword, IOC | `TELEGRAM_API_ID` + `TELEGRAM_API_HASH` |

---

## Run locally

```bash
cd VAPT-AI
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # edit: set IRON360_ADMIN_PASSWORD at minimum
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
# open http://127.0.0.1:8000
```

No `ANTHROPIC_API_KEY` → AI engine runs in **SIMULATION** mode (no tokens, demo flow).

---

## Environment variables

### Core

| Variable | Default | Description |
|---|---|---|
| `IRON360_ADMIN_PASSWORD` | — | First admin password (seeded once, stored as PBKDF2 hash) |
| `IRON360_JWT_SECRET` | auto | JWT signing secret (auto-generated to `data/.jwt_secret`) |
| `ANTHROPIC_API_KEY` | — | Claude API key — omit for SIMULATION mode |
| `IRON360_ADMIN_USERNAME` | `admin` | First admin username |
| `IRON360_AI_MODEL` | `claude-opus-4-8` | Claude model for the AI engine |
| `IRON360_AI_EFFORT` | `high` | Thinking effort: `low / medium / high` |
| `IRON360_JWT_TTL_MINUTES` | `480` | Session lifetime in minutes |
| `IRON360_TOOL_TIMEOUT` | `600` | Max seconds per tool execution |
| `IRON360_EXECUTOR_ENABLED` | `true` | Set `false` to disable real tool execution |
| `IRON360_ALLOWED_ORIGINS` | `http://127.0.0.1:8000` | CORS origins |

### Threat Intelligence APIs

| Variable | Description |
|---|---|
| `SHODAN_API_KEY` | Shodan internet scan data |
| `ABUSEIPDB_API_KEY` | AbuseIPDB IP reputation |
| `VIRUSTOTAL_API_KEY` | VirusTotal multi-engine scan |
| `GREYNOISE_API_KEY` | GreyNoise internet noise classification |
| `OTX_API_KEY` | OTX AlienVault threat sharing |
| `TELEGRAM_API_ID` | Telegram MTProto client ID |
| `TELEGRAM_API_HASH` | Telegram MTProto client hash |

---

## Security notes

- No credentials are hardcoded. Admin seeded once from `IRON360_ADMIN_PASSWORD`,
  stored as PBKDF2-SHA256. Rotate after first login via Settings.
- JWT secret auto-generates to `data/.jwt_secret` (gitignored) if unset.
- `.env`, local DB, and evidence files are gitignored.
- Strict CSP + security headers on every response.
- Scope enforcement: executor validates every target against declared scope
  before spawning any tool.
- SSE auth: `EventSource` passes JWT via `?_auth=` query param (browser API limitation).
