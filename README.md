<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=rect&color=0:0a0d14,55:0284c7,100:3ddc97&height=140&text=web-audit&fontSize=46&fontColor=ffffff&fontAlign=50&fontAlignY=50" />
</p>

<p align="center">
  <b>All-in-One Web &amp; API Security Posture Auditor.</b><br>
  HTTP Headers · TLS/SSL · Session Cookies · CORS · Stack Fingerprinting · Attack Surface · Direct <code>pentest-reporter</code> Export.
</p>

<p align="center">
  <a href="https://github.com/FonsecR/web-audit/actions/workflows/ci.yml"><img src="https://github.com/FonsecR/web-audit/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/version-1.0.0-0284c7?style=flat-square" />
  <img src="https://img.shields.io/badge/python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/mode-non--intrusive-7b2cbf?style=flat-square" />
  <img src="https://img.shields.io/badge/license-MIT-3ddc97?style=flat-square" />
</p>

<p align="center">
  <b>🌐 English</b> · <a href="README.pt-BR.md">🇧🇷 Português (PT-BR)</a>
</p>

<p align="center">
  <img src="docs/demo.gif" width="800" alt="Live demo: web-audit exporting directly into pentest-reporter" /><br>
  <sub>Live workflow: <code>web-audit</code> auditing lab target → exporting YAML findings → <code>pentest-reporter</code> generating executive HTML report (<a href="docs/demo.mp4">720p MP4</a>)</sub>
</p>

---

## ✨ Audit Modules

| Module | Checks Performed |
|---|---|
| **HTTP Security Headers** | `Strict-Transport-Security`, `Content-Security-Policy` (flagging `unsafe-inline`/`unsafe-eval`), `X-Content-Type-Options`, `X-Frame-Options` / `frame-ancestors`, `Referrer-Policy`, `Permissions-Policy` |
| **TLS / SSL** | Negotiated protocol version (flags TLS 1.0/1.1), cipher suite, certificate issuer, SANs, and days remaining until expiration |
| **Cookie Hardening** | `Secure`, `HttpOnly`, and `SameSite` attributes, elevating severity on sensitive session identifiers (`session`, `token`, `auth`, `jwt`) |
| **CORS Misconfigurations** | Arbitrary `Origin` reflection paired with `Access-Control-Allow-Credentials: true` and wildcard `*` exposures |
| **Banner & Stack Leakage** | Version disclosure in `Server`, `X-Powered-By`, `X-AspNet-Version`, `<meta name="generator">`, and passive stack fingerprints |
| **HTTP Methods & Redirects** | Traces redirect chains and inspects `OPTIONS` advertised methods (e.g., `TRACE` / XST risk) |
| **Public Discovery Surface** | Probes `robots.txt`, `sitemap.xml`, `/.well-known/security.txt` (RFC 9116), and `/.well-known/openid-configuration` |
| **Posture Score** | Quantitative `0–100` score mapped to an **`A+` through `F`** security grade |

---

## 🔗 Native `pentest-reporter` Integration

`web-audit` exports structured findings complete with CVSS v3.x scores, CWE mappings, OWASP tags, raw HTTP evidence, and remediation steps ready for [**FonsecR/pentest-reporter**](https://github.com/FonsecR/pentest-reporter):

```bash
# 1. Audit authorized target and export structured YAML
web-audit https://app.example.lab --client "ACME Lab" --export-yaml findings.yaml

# 2. Render executive HTML report (dark or corporate light theme)
pentest-reporter findings.yaml --theme light --open
```

---

## 🚀 Installation & CLI Usage

```bash
git clone https://github.com/FonsecR/web-audit.git
cd web-audit
pip install .

web-audit https://app.example.lab
```

| Flag | Description |
|---|---|
| `-t, --timeout SEC` | Per-request timeout in seconds (default: `10`) |
| `-k, --insecure` | Ignore TLS certificate errors (internal lab targets) |
| `--skip-surface` | Skip `.well-known` / `robots.txt` discovery requests |
| `--json FILE` | Export full structured scan telemetry as JSON |
| `--export-yaml FILE` | Export findings in `pentest-reporter` YAML schema |
| `--client NAME` | Client name embedded in exported YAML report |
| `--fail-on SEV` | Exit with code `2` if any finding ≥ `SEV` (CI/CD quality gate) |

---

## 🧪 Automated Offline Tests

All unit tests run 100% offline against an ephemeral local Python HTTP lab server:

```bash
pip install -e ".[dev]"
pytest -v
```

## ⚠️ Disclaimer

Non-intrusive **Web & API security posture auditing** utility strictly intended for **authorized targets**. Performs no active exploitation, fuzzing, or brute-force attacks.

---

<p align="center">Built by <a href="https://github.com/FonsecR">Renato Fonseca</a> · Offensive Security &amp; AppSec</p>
