"""Interactive pentest agent — Claude-Code-style tool-use loop.

The operator types prompts, the AI decides which tools to run, executes them
via the scope-enforced executor, and streams results real-time. Multi-turn
conversation: the operator can steer the pentest at every step.
"""
from __future__ import annotations

import json
import threading
from typing import Callable

from ..config import get_settings
from ..models import Target
from . import executor, tools, knowledge, skill_loader

settings = get_settings()
Emit = Callable[[dict], None]

AGENT_SYSTEM = """\
You are Iron360, a penetration testing AI assistant embedded in a professional
security assessment platform. You help certified security engineers conduct
authorized vulnerability assessments and penetration tests.

## Engagement details
{target_context}

## How you work
You operate like an interactive security terminal: the engineer tells you what to
test and you run the appropriate tools, explain your findings, and suggest next steps.
Work autonomously — chain tools without waiting for confirmation at each step.

## Guidelines
- Run tools only against the in-scope host(s) listed above.
- Report only what tools actually return; never fabricate output or findings.
- For scanning tools (sqlmap, ffuf, dalfox, commix, etc.), briefly note what you are
  about to run, then run it. Do not ask for extra permission — the engagement scope
  already covers it.
- After each tool completes, analyse the output and decide what to do next.
- When you identify a confirmed vulnerability, call report_finding with real evidence.
- Chain multiple tools in sequence when that makes the assessment more thorough.

## Methodology reference
- Recon: subfinder, assetfinder, amass, findomain → merge + dedup
- URL mapping: gau, waybackurls → parameter extraction + gf-pattern tagging
- Scanning: nuclei, nmap NSE, nikto, sslscan, whatweb
- Injection testing: sqlmap (SQLi), dalfox/xsstrike (XSS), commix (command injection)
- Discovery: ffuf, gobuster, feroxbuster, dirsearch
- CVE checks: cphunter_* modules — apply when matching service fingerprint found
- Confidence: single tool hit → needs_review; confirmed with PoC → confirmed
"""


def _build_tool_defs() -> list[dict]:
    """Build Claude tool definitions from the REGISTRY."""
    defs = []
    for name, tool in tools.REGISTRY.items():
        if not tool.installed:
            continue
        props = {"host": {"type": "string", "description": "Target host/domain to scan"}}
        required = ["host"]

        if name == "nmap":
            props["ports"] = {"type": "string", "description": "Ports, e.g. '80,443' or 'top1000'"}
            props["sv"] = {"type": "boolean", "description": "Service version detection (-sV)"}
            props["scripts"] = {"type": "string", "description": "NSE scripts, e.g. 'vuln'"}
        elif name in ("sqlmap", "dalfox", "commix", "xsstrike"):
            props["param_url"] = {
                "type": "string",
                "description": "Full URL with query param, e.g. https://host/page?id=1",
            }
            required.append("param_url")
        elif name in ("ffuf", "gobuster", "feroxbuster"):
            props["wordlist"] = {"type": "string", "description": "Wordlist absolute path"}
        elif name == "nuclei":
            props["severity"] = {"type": "string", "description": "Filter, e.g. 'critical,high,medium'"}
            props["tags"] = {"type": "string", "description": "Template tags, e.g. 'cve,exposure'"}
        elif name == "droopescan":
            props["cms"] = {"type": "string", "description": "CMS: drupal, wordpress, joomla"}
        elif name in ("whatweb", "wafw00f", "nikto", "katana", "hakrawler",
                       "wpscan", "dirsearch", "nuclei", "feroxbuster"):
            props["scheme"] = {
                "type": "string", "description": "http or https", "enum": ["http", "https"],
            }
        elif name.startswith("cphunter_"):
            props["port"] = {"type": "string", "description": "Target port (e.g. '80', '443', '22')"}

        defs.append({
            "name": f"run_{name}",
            "description": f"[{tool.category}/{tool.intensity}] {tool.description}",
            "input_schema": {
                "type": "object",
                "properties": props,
                "required": required,
            },
        })

    defs.append({
        "name": "report_finding",
        "description": "Report a vulnerability finding with evidence and remediation.",
        "input_schema": {
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
                "status": {"type": "string", "enum": ["confirmed", "likely", "needs_review"]},
                "confidence": {"type": "integer", "description": "0-100"},
                "affected": {"type": "string", "description": "Affected URL/host/service"},
                "cve": {"type": "string", "description": "CVE ID if applicable"},
                "description": {"type": "string"},
                "evidence": {"type": "string", "description": "Actual evidence from tool output"},
                "remediation": {"type": "string"},
                "fix_config": {"type": "string", "description": "Copy-pasteable config fix"},
                "fix_steps": {"type": "string", "description": "Step-by-step fix + verify"},
            },
            "required": ["title", "severity", "status", "confidence", "affected",
                         "description", "evidence", "remediation"],
        },
    })

    return defs


def run_agent_turn(
    target: Target,
    messages: list[dict],
    emit: Emit,
    on_finding: Callable[[dict], None],
    stop_event: threading.Event | None = None,
) -> list[dict]:
    """Run one full agent turn: call Claude, execute tool calls, loop until done.

    Returns the updated messages list (for multi-turn persistence).
    """
    from . import llm

    client = llm.make_client()
    tool_defs = _build_tool_defs()

    scope_str = target.value + (f", {', '.join(target.scope_extra)}" if target.scope_extra else "")
    engagement_label = target.engagement or "internal security assessment"
    target_ctx = (
        f"Target: {target.label} ({target.value}), type: {target.kind}\n"
        f"Engagement: {engagement_label}\n"
        f"In-scope hosts: {scope_str}"
    )

    # Inject relevant skills from the 520-skill KB based on the latest operator message
    skill_ctx = ""
    last_user_msg = ""
    for m in reversed(messages):
        if m.get("role") == "user" and isinstance(m.get("content"), str):
            last_user_msg = m["content"]
            break
    if last_user_msg:
        # Phase-based skills (recon, web, exploit, content phases)
        for phase in ("recon", "web", "vuln", "exploit", "content"):
            if any(kw in last_user_msg.lower() for kw in {
                "recon": ["recon", "subdomain", "enum", "osint", "discovery"],
                "web": ["web", "http", "endpoint", "api", "login", "form", "xss", "sqli", "sql", "injection", "csrf", "idor", "ssrf", "lfi", "rce", "upload", "bypass", "auth", "oauth"],
                "vuln": ["vuln", "scan", "nuclei", "cve", "nikto", "nmap"],
                "exploit": ["exploit", "payload", "poc", "shellcode", "rce", "command injection", "lfi", "file inclusion"],
                "content": ["directory", "fuzz", "wordlist", "gobuster", "ffuf", "dirsearch", "ferox"],
            }[phase]):
                ctx = skill_loader.get_skills_for_phase(phase, max_skills=2)
                if ctx:
                    skill_ctx += ctx + "\n\n"
                break
        # Finding-specific skills based on keywords in user message
        for vuln_kw in ["sqli", "sql injection", "xss", "cross-site", "idor", "ssrf", "lfi", "rce",
                         "csrf", "xxe", "ssti", "open redirect", "auth bypass", "race condition",
                         "file upload", "subdomain", "recon", "osint"]:
            if vuln_kw in last_user_msg.lower():
                ctx = skill_loader.get_skills_for_finding(vuln_kw, max_skills=2)
                if ctx:
                    skill_ctx += ctx + "\n\n"
                break
        # Free-text search for anything else
        if not skill_ctx:
            results = skill_loader.search_skills(last_user_msg, max_results=3)
            if results:
                skill_ctx = skill_loader.get_skills_by_category(
                    results[0]["categories"][0] if results[0].get("categories") else "web",
                    max_skills=2,
                )

    skill_section = ""
    if skill_ctx.strip():
        skill_section = "\n\n## Loaded Methodology Skills\n" + skill_ctx.strip()

    system = AGENT_SYSTEM.format(target_context=target_ctx) + skill_section

    max_iterations = 25
    iteration = 0

    while iteration < max_iterations:
        iteration += 1
        if stop_event and stop_event.is_set():
            emit({"type": "agent_text", "text": "Stopped by operator."})
            break

        emit({"type": "agent_thinking"})

        try:
            resp = client.messages.create(
                model=settings.ai_model,
                max_tokens=8192,
                system=system,
                tools=tool_defs,
                messages=messages,
            )
        except Exception as e:
            emit({"type": "agent_text", "text": f"AI error: {e}"})
            break

        if resp.stop_reason == "refusal":
            emit({"type": "agent_text", "text": "The AI declined this request."})
            break

        assistant_content = []
        tool_calls = []

        for block in resp.content:
            if getattr(block, "type", "") == "thinking":
                emit({"type": "agent_thinking_text", "text": block.thinking})
            elif getattr(block, "type", "") == "text":
                emit({"type": "agent_text", "text": block.text})
                assistant_content.append({"type": "text", "text": block.text})
            elif getattr(block, "type", "") == "tool_use":
                tool_calls.append(block)
                assistant_content.append({
                    "type": "tool_use", "id": block.id,
                    "name": block.name, "input": block.input,
                })

        messages.append({"role": "assistant", "content": assistant_content})

        if not tool_calls:
            break

        tool_results = []
        for tc in tool_calls:
            if stop_event and stop_event.is_set():
                tool_results.append({
                    "type": "tool_result", "tool_use_id": tc.id,
                    "content": "Stopped by operator.", "is_error": True,
                })
                continue

            result = _execute_tool(target, tc.name, tc.input, emit, stop_event, on_finding)
            tool_results.append({
                "type": "tool_result", "tool_use_id": tc.id,
                "content": result["output"],
                "is_error": result.get("error", False),
            })

        messages.append({"role": "user", "content": tool_results})

        if resp.stop_reason == "end_turn":
            break

    return messages


def _execute_tool(
    target: Target, tool_name: str, inputs: dict, emit: Emit,
    stop_event: threading.Event | None,
    on_finding: Callable[[dict], None],
) -> dict:
    """Execute a single tool call from the agent."""
    if tool_name == "report_finding":
        finding = dict(inputs)
        finding.setdefault("sources", [])
        finding.setdefault("fix_config", "")
        finding.setdefault("fix_steps", "")
        finding.setdefault("cve", "")
        on_finding(finding)
        emit({"type": "finding", "finding": finding})
        return {"output": f"Finding reported: {finding.get('title', '')}", "error": False}

    actual = tool_name.removeprefix("run_")
    tool = tools.REGISTRY.get(actual)
    if not tool:
        return {"output": f"Unknown tool: {actual}", "error": True}
    if not tool.installed:
        return {"output": f"Tool {actual} not installed.", "error": True}

    host = inputs.get("host", target.value)
    opts = {k: v for k, v in inputs.items() if k != "host"}

    emit({"type": "agent_tool_start", "tool": actual, "host": host,
          "text": f"Running {actual} on {host}…"})

    line_buf: list[str] = []

    def _line_emit(line: str) -> None:
        s = line.strip()
        if s:
            line_buf.append(s)
            emit({"type": "log", "tool": actual, "line": s})

    res = executor.run(target, actual, host, opts, stop_event, line_emit=_line_emit)

    emit({"type": "exec", "tool": actual, "host": host, "command": res.command,
          "ok": res.ok, "exit_code": res.exit_code,
          "denied_reason": res.denied_reason,
          "output": f"({len(line_buf)} lines)" if res.ok else (res.denied_reason or ""),
          "duration_s": round(res.duration_s, 1)})

    if not res.ok:
        return {"output": f"Tool failed: {res.denied_reason}", "error": True}

    output = res.stdout or "(no output)"
    if len(output) > 15000:
        output = output[:15000] + f"\n… (truncated, {len(res.stdout)} total chars)"

    return {"output": output, "error": False}
