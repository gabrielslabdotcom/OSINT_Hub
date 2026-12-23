# Phase 0 — Phishing header playbook

Use this checklist on each suspicious message **before** relying on OSINT_Hub (or after exporting `.eml` into **Email** mode). Sanitize copies you share: redact your personal address and any message bodies that contain private content.

## Extract once per message

| Step | Field | Why it matters |
|------|--------|----------------|
| 1 | **Return-Path** and **From** domain (not display name) | True sender axis vs forged “Google” display name |
| 2 | **Authentication-Results** (`spf=`, `dkim=`, `dmarc=`) | Spoof vs compromised relay vs aligned lookalike |
| 3 | **Received** chain (first external IP + PTR) | Sending infra for GreyNoise / AbuseIPDB / IPinfo |
| 4 | **Message-ID** host part | Campaign clustering across related mails |
| 5 | All **URLs** and HTML `href`s (decode punycode) | Landing domains → Hub targets |
| 6 | **ARC** / **X-Google-*** if present | Real Google pipeline vs paste-on headers |

## Hub runs (without Email mode)

1. Run **domain** mode for each **registrable** domain (e.g. `judgmentcooperation.world`), not only a subdomain hostname.
2. If a lure URL uses a specific host (`knowledge-academy.example`), also ensure that host is in DNS expansion (Email mode does this automatically).
3. Keep PopOS `.env` in sync with your Mac when you rotate keys (Tools Hub restart only reloads the server box).
4. Prefer **Analyze · Claude** after regenerating `report.md` so collector execution status is visible.

## Intent hypotheses (test with evidence)

- **Credential harvest** — login page on a non-Google host; form posts elsewhere (URLScan title / tech).
- **Deliverability / spray** — volume “registration” mail with thin landing pages.
- **Follow-on** — first mail opens a thread; the link appears later.

## What Hub Email mode automates

Paste headers or upload `.eml` in the console (**Email** mode). The parser extracts auth results, sending IPs, and URLs, then fans out DNS / RDAP / mail-auth / URLScan submit / IP intel and writes an attack-path-oriented report for LLM analysis.

Redirect chains are followed from this machine, so the landing host sees your IP address. Each hop is resolved first, and any URL that leads to a private, loopback, link-local, or otherwise non-public address is recorded but not requested.
