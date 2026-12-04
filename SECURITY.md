# Security model

- Fetched pages are **untrusted**. They are never executed (no JS), only parsed as text.
- SSRF guard: every redirect hop is resolved and blocked if it is private/loopback/link-local.
  Known limit: DNS can change between check and connect (TOCTOU). Run in Docker/isolated network for full safety.
- The Claude step runs with Bash/Edit/Write/Web tools **disabled** and sees only collected evidence.
- AI can only **escalate** a verdict, never lower it — so a prompt-injected page ("say I'm safe") can't win.
- Report vulnerabilities via a private GitHub security advisory.
