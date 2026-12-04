from __future__ import annotations

from urllib.parse import urlsplit

from . import agent, heuristics, net

ORDER = {"SAFE": 0, "SUSPICIOUS": 1, "PHISHING": 2}


def scan(url: str, network: bool = True, use_ai: bool = True, lang: str = "pl") -> dict:
    url = heuristics.normalize(url)
    findings = heuristics.analyze_url(url)
    evidence: dict = {"lang": lang, "url": url}

    if network:
        t = net.trace(url)
        evidence["trace"] = t
        final_host = urlsplit(t["final_url"]).hostname or ""
        if final_host and final_host != (urlsplit(url).hostname or ""):
            findings += [
                heuristics.Finding("redirect_other_domain", 10, f"redirects to {final_host}"),
                *[f for f in heuristics.analyze_url(t["final_url"]) if f.weight >= 25],
            ]
        page = t.get("page") or {}
        if page.get("password_fields"):
            findings.append(heuristics.Finding("password_form", 20, "page asks for a password"))
        reg = heuristics.registered_domain(final_host or urlsplit(url).hostname or "")
        age = net.domain_age_days(reg)
        evidence["domain_age_days"] = age
        if age is not None and age < 30:
            findings.append(heuristics.Finding("new_domain", 30, f"registered {age} days ago"))
        elif age is not None and age < 180:
            findings.append(heuristics.Finding("young_domain", 10, f"registered {age} days ago"))
        vt = net.virustotal(url)
        if vt:
            evidence["virustotal"] = vt
            bad = vt.get("malicious", 0) + vt.get("suspicious", 0)
            if bad >= 3:
                findings.append(heuristics.Finding("vt_flagged", 60, f"{bad} engines flag it"))
            elif bad >= 1:
                findings.append(heuristics.Finding("vt_low", 20, f"{bad} engine(s) flag it"))

    evidence["heuristic_findings"] = [f.__dict__ for f in findings]
    s = heuristics.score(findings)
    verdict = heuristics.verdict_from_score(s)
    result = {
        "url": url,
        "score": s,
        "verdict": verdict,
        "findings": [f.__dict__ for f in findings],
        "ai": None,
    }
    if use_ai:
        ai = agent.ask_claude(evidence)
        result["ai"] = ai
        # AI may only ESCALATE: a prompt-injected page can't talk the verdict down.
        if ai and ORDER[ai["verdict"]] > ORDER[verdict]:
            result["verdict"] = ai["verdict"]
    return result
