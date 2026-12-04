"""Safe network recon: SSRF-guarded redirect tracing, page fingerprint, RDAP, VirusTotal."""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import socket
import urllib.error
import urllib.request
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

UA = "Mozilla/5.0 (compatible; phishscan/0.1)"
MAX_BYTES = 200_000


class UnsafeTarget(Exception):
    pass


def assert_public(host: str) -> None:
    """Refuse localhost/private/link-local targets (SSRF guard)."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as e:
        raise UnsafeTarget(f"DNS failure: {e}") from e
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise UnsafeTarget(f"{host} resolves to non-public address {ip}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


class _Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.title = ""
        self._in_title = False
        self.forms: list[dict] = []
        self.password_fields = 0
        self.text: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self._in_title = True
        elif tag in ("script", "style"):
            self._skip += 1
        elif tag == "form":
            self.forms.append({"action": a.get("action", ""), "method": a.get("method", "get")})
        elif tag == "input" and (a.get("type") or "").lower() == "password":
            self.password_fields += 1

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if self._in_title:
            self.title += data.strip()
        elif not self._skip and data.strip():
            self.text.append(data.strip())


def trace(url: str, max_hops: int = 6, timeout: int = 8) -> dict:
    """Follow redirects manually, checking every hop; never executes JS."""
    chain, page = [], None
    cur = url
    for _ in range(max_hops + 1):
        host = urlsplit(cur).hostname or ""
        try:
            assert_public(host)
        except UnsafeTarget as e:
            chain.append({"url": cur, "error": str(e)})
            break
        req = urllib.request.Request(cur, headers={"User-Agent": UA})
        try:
            resp = _opener.open(req, timeout=timeout)
            status, headers, body = resp.status, resp.headers, resp.read(MAX_BYTES)
        except urllib.error.HTTPError as e:
            status, headers, body = e.code, e.headers, b""
            try:
                body = e.read(MAX_BYTES)
            except Exception:
                pass
        except Exception as e:  # noqa: BLE001
            chain.append({"url": cur, "error": f"{type(e).__name__}: {e}"})
            break
        chain.append({"url": cur, "status": status})
        loc = headers.get("Location")
        if 300 <= status < 400 and loc:
            cur = urljoin(cur, loc)
            continue
        p = _Page()
        try:
            p.feed(body.decode("utf-8", "replace"))
        except Exception:
            pass
        page = {
            "title": p.title[:200],
            "forms": p.forms[:5],
            "password_fields": p.password_fields,
            "text_excerpt": " ".join(p.text)[:1500],
        }
        break
    return {"chain": chain, "final_url": chain[-1]["url"] if chain else url, "page": page}


def domain_age_days(domain: str, timeout: int = 8) -> int | None:
    """Domain age via public RDAP. None if unknown."""
    try:
        req = urllib.request.Request(f"https://rdap.org/domain/{domain}", headers={"User-Agent": UA})
        data = json.load(urllib.request.urlopen(req, timeout=timeout))
        for ev in data.get("events", []):
            if ev.get("eventAction") == "registration":
                dt = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                return (datetime.now(timezone.utc) - dt).days
    except Exception:
        return None
    return None


def virustotal(url: str, timeout: int = 10) -> dict | None:
    key = os.environ.get("VT_API_KEY")
    if not key:
        return None
    uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    try:
        req = urllib.request.Request(
            f"https://www.virustotal.com/api/v3/urls/{uid}", headers={"x-apikey": key}
        )
        data = json.load(urllib.request.urlopen(req, timeout=timeout))
        return data["data"]["attributes"]["last_analysis_stats"]
    except Exception:
        return None
