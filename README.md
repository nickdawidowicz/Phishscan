# phishscan

Open-source link checker for phishing and scams. Three layers:

1. **Offline heuristics** – typosquatting, brand-in-subdomain, punycode, `@` trick, IP hosts, risky TLDs, shorteners.
2. **Safe recon** – SSRF-guarded redirect tracing, login-form detection, domain age (RDAP), optional VirusTotal.
3. **Optional Claude Code verdict** – `claude -p` with all tools disabled, reads only the collected evidence.

Zero Python dependencies (stdlib only).

## Install

```bash
git clone https://github.com/YOUR_USER/phishscan && cd phishscan
pip install -e .
```

## Use

```bash
phishscan "https://paypa1.com/login"          # full scan (+ Claude if installed)
phishscan "https://example.com" --no-ai       # no Claude
phishscan "https://example.com" --offline     # heuristics only, no network
phishscan "https://example.com" --json        # for scripts / bots
```

Exit code: `0` safe, `1` suspicious, `2` phishing.

Optional: `export VT_API_KEY=...` (free VirusTotal key) to add reputation data.

## Docker (recommended on a server)

```bash
docker build -t phishscan .
docker run --rm phishscan "https://suspicious.example" --no-ai
```

## Claude Code subagent

Copy `.claude/agents/phish-checker.md` into your project, then ask Claude Code:
*"use phish-checker on https://..."*.

## Python API

```python
from phishscan.scanner import scan
print(scan("https://paypa1.com/login", use_ai=False)["verdict"])
```

## Limits

Heuristics produce false positives and negatives. Treat this as a helper, not a guarantee.
See [SECURITY.md](SECURITY.md).

## License

MIT
