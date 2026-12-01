"""Skill loader — 520 skills compiled from Claude Code local skill library.

Provides dynamic injection of VAPT methodology, threat intel, detection,
dev patterns, compliance, and general security skills into AI prompts.
"""
from __future__ import annotations

import json
import logging
from functools import lru_cache
from pathlib import Path

log = logging.getLogger("iron360.skill_loader")

_KB_PATH = Path(__file__).parent / "skills_kb.json"

# Vuln keyword → skill categories
_VULN_CATEGORY_MAP: dict[str, list[str]] = {
    "sqli":               ["sqli", "injection"],
    "sql injection":      ["sqli", "injection"],
    "nosql":              ["sqli", "injection"],
    "xss":                ["xss", "injection"],
    "cross-site script":  ["xss"],
    "ssti":               ["ssti", "injection"],
    "xxe":                ["xxe", "injection"],
    "ssrf":               ["ssrf"],
    "rce":                ["rce", "exploit"],
    "command injection":  ["rce", "exploit"],
    "code execution":     ["rce", "exploit"],
    "idor":               ["idor", "bac"],
    "broken access":      ["idor", "bac"],
    "access control":     ["idor", "bac"],
    "auth bypass":        ["auth", "bypass"],
    "authentication":     ["auth"],
    "ato":                ["ato", "auth"],
    "account takeover":   ["ato", "auth"],
    "oauth":              ["oauth", "auth"],
    "mfa":                ["mfa", "auth"],
    "2fa":                ["mfa", "auth"],
    "saml":               ["saml", "auth"],
    "csrf":               ["csrf"],
    "race condition":      ["race"],
    "race":               ["race"],
    "file upload":        ["upload"],
    "unrestricted upload":["upload"],
    "http smuggling":     ["smuggling"],
    "request smuggling":  ["smuggling"],
    "cache poison":       ["cache"],
    "cache deception":    ["cache"],
    "graphql":            ["graphql", "api"],
    "api misconfiguration":["api", "misconfig"],
    "cors":               ["api", "misconfig"],
    "open redirect":      ["open_redirect", "web"],
    "lfi":                ["lfi", "injection"],
    "rfi":                ["lfi", "injection"],
    "path traversal":     ["lfi", "injection"],
    "directory traversal":["lfi", "injection"],
    "subdomain":          ["subdomain", "recon"],
    "subdomain takeover": ["subdomain", "recon"],
    "vpn":                ["vpn", "network"],
    "ntlm":               ["ntlm_info", "network"],
    "smb":                ["network"],
    "sharepoint":         ["sharepoint", "web"],
    "aspnet":             ["aspnet", "web"],
    "cloud misconfig":    ["cloud_misconfig", "cloud"],
    "s3":                 ["cloud", "misconfig"],
    "iam":                ["cloud", "auth"],
    "kubernetes":         ["cloud", "k8s"],
    "docker":             ["cloud", "devops"],
    "android":            ["android", "mobile"],
    "ios":                ["ios", "mobile"],
    "apk":                ["android", "mobile"],
    "mobile":             ["mobile"],
    "web3":               ["web3", "blockchain"],
    "smart contract":     ["web3", "blockchain"],
    "defi":               ["web3", "blockchain"],
    "phishing":           ["phishing", "threat_actor"],
    "malware":            ["malware", "dfir"],
    "ransomware":         ["ransomware", "threat_actor"],
    "threat actor":       ["threat_actor", "cti"],
    "cve":                ["cve", "vuln"],
    "vulnerability":      ["vuln", "security"],
    "recon":              ["recon", "osint"],
    "osint":              ["recon", "osint"],
    "domain":             ["recon", "osint"],
    "subdomain enum":     ["recon", "osint"],
    "port scan":          ["network", "recon"],
    "nmap":               ["network", "recon"],
    "nuclei":             ["vuln", "security"],
    "llm":                ["ai", "llm"],
    "prompt injection":   ["ai", "llm"],
    "ai":                 ["ai", "llm"],
    "sigma":              ["detection", "siem"],
    "yara":               ["detection", "siem"],
    "siem":               ["detection", "siem"],
    "log analysis":       ["detection", "siem"],
    "incident response":  ["dfir"],
    "forensic":           ["dfir"],
    "compliance":         ["compliance", "grc"],
    "hipaa":              ["compliance", "grc"],
    "pci":                ["compliance", "grc"],
    "pentest":            ["methodology", "pentest"],
    "red team":           ["methodology", "redteam"],
    "bug bounty":         ["methodology", "pentest"],
    "okta":               ["auth", "identity"],
    "entra":              ["auth", "identity", "cloud"],
    "active directory":   ["network", "auth"],
    "ldap":               ["network", "auth"],
    "kerberos":           ["network", "auth"],
    "vpn attack":         ["vpn", "network"],
    "enterprise vpn":     ["vpn", "network"],
    "django":             ["django", "backend", "dev"],
    "fastapi":            ["fastapi", "backend", "dev"],
    "flask":              ["backend", "dev"],
    "rails":              ["backend", "dev"],
    "laravel":            ["backend", "dev"],
    "spring":             ["backend", "dev"],
    "react":              ["frontend", "dev"],
    "vue":                ["frontend", "dev"],
    "angular":            ["frontend", "dev"],
    "python":             ["python", "dev"],
    "golang":             ["golang", "dev"],
    "rust":               ["rust", "dev"],
    "javascript":         ["frontend", "dev"],
    "typescript":         ["frontend", "dev"],
    "terraform":          ["devops", "cloud"],
    "cicd":               ["devops", "cicd"],
    "supply chain":       ["supply_chain", "security"],
    "dark web":           ["darkweb", "cti"],
    "infostealer":        ["infostealer", "cti"],
    "initial access":     ["cti", "threat_actor"],
    "ioc":                ["ioc", "cti"],
    "indicator":          ["ioc", "cti"],
    "stix":               ["stix", "cti"],
    "mitre":              ["mitre", "cti"],
    "ttps":               ["mitre", "cti"],
    "report":             ["reporting"],
    "bugcrowd":           ["reporting", "methodology"],
    "api":                ["api", "web"],
    "graphql":            ["graphql", "api"],
    "rest":               ["api", "web"],
}

# Scan phase → skill categories
_PHASE_CATEGORY_MAP: dict[str, list[str]] = {
    "recon":       ["recon", "osint", "subdomain"],
    "fingerprint": ["recon", "web", "security"],
    "port":        ["network", "security"],
    "crawl":       ["web", "recon", "osint"],
    "vuln":        ["vuln", "web", "owasp", "security"],
    "content":     ["web", "pentest", "exploit", "hunt"],
    "exploit":     ["exploit", "rce", "sqli", "hunt"],
    "auth":        ["auth", "web"],
    "cloud":       ["cloud", "cloud_misconfig"],
    "mobile":      ["mobile", "android"],
    "api":         ["api", "web"],
    "report":      ["reporting", "methodology"],
}


@lru_cache(maxsize=1)
def _load_kb() -> dict:
    if not _KB_PATH.exists():
        log.warning("skills_kb.json not found at %s", _KB_PATH)
        return {}
    try:
        with open(_KB_PATH) as f:
            return json.load(f)
    except Exception as e:
        log.error("Failed to load skills KB: %s", e)
        return {}


def _score_skill(skill: dict, target_cats: set[str], keywords: list[str] = None) -> int:
    """Score a skill's relevance. Higher = more relevant."""
    cats = set(skill.get("categories", []))
    score = len(cats & target_cats) * 10
    if keywords:
        desc = (skill.get("description", "") + " " + skill.get("content", "")[:500]).lower()
        score += sum(5 for kw in keywords if kw in desc)
    return score


def get_skills_for_phase(phase: str, max_skills: int = 3) -> str:
    """Return consolidated methodology for a scan phase."""
    kb = _load_kb()
    if not kb:
        return ""
    target_cats = set(_PHASE_CATEGORY_MAP.get(phase, []))
    if not target_cats:
        return ""
    scored = []
    for name, skill in kb.items():
        s = _score_skill(skill, target_cats)
        if s > 0:
            scored.append((s, name, skill))
    scored.sort(reverse=True)
    selected = scored[:max_skills]
    if not selected:
        return ""
    parts = [f"### [{name}]\n{skill['content'][:2000]}" for _, name, skill in selected]
    return "\n\n".join(parts)


def get_skills_for_finding(vuln_title: str, max_skills: int = 2) -> str:
    """Return methodology for a specific vuln/finding type."""
    kb = _load_kb()
    if not kb:
        return ""
    title_lower = vuln_title.lower()
    target_cats = set()
    keywords = []
    for keyword, cats in _VULN_CATEGORY_MAP.items():
        if keyword in title_lower:
            target_cats.update(cats)
            keywords.append(keyword)
    if not target_cats:
        target_cats = {"web", "security", "methodology"}
    scored = []
    for name, skill in kb.items():
        s = _score_skill(skill, target_cats, keywords)
        if s > 0:
            scored.append((s, name, skill))
    scored.sort(reverse=True)
    selected = scored[:max_skills]
    if not selected:
        return ""
    parts = [f"### Skill: {name}\n{skill['content'][:2000]}" for _, name, skill in selected]
    return "\n\n".join(parts)


def search_skills(query: str, max_results: int = 5) -> list[dict]:
    """Full-text search across all 520 skills by description + content."""
    kb = _load_kb()
    if not kb:
        return []
    q_lower = query.lower()
    words = q_lower.split()
    results = []
    for name, skill in kb.items():
        haystack = (skill.get("description", "") + " " + skill.get("content", "")[:1000]).lower()
        score = sum(1 for w in words if w in haystack)
        if score > 0:
            results.append({
                "name": name,
                "description": skill.get("description", ""),
                "categories": skill.get("categories", []),
                "score": score,
            })
    results.sort(key=lambda x: x["score"], reverse=True)
    return results[:max_results]


def get_skills_by_category(category: str, max_skills: int = 3) -> str:
    """Get skills by explicit category name."""
    kb = _load_kb()
    if not kb:
        return ""
    matched = []
    for name, skill in kb.items():
        if category in skill.get("categories", []):
            matched.append((name, skill))
    if not matched:
        return ""
    parts = [f"### [{name}]\n{skill['content'][:2000]}" for name, skill in matched[:max_skills]]
    return "\n\n".join(parts)


def get_all_methodology_summary() -> str:
    """Compact summary of all loaded skills for system prompt."""
    kb = _load_kb()
    if not kb:
        return ""
    from collections import Counter
    cat_count: Counter = Counter()
    for skill in kb.values():
        for c in skill.get("categories", []):
            cat_count[c] += 1
    top_cats = ", ".join(f"{c}({n})" for c, n in cat_count.most_common(15))
    return f"{len(kb)} VAPT/security/dev skills loaded. Top categories: {top_cats}"


def skill_count() -> int:
    return len(_load_kb())
