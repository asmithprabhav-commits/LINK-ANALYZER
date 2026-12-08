# Changelog

## 2.0.0 (unreleased)

### Added
- `phishscan` package: URL parsing with the Public Suffix List and explainable, weighted rules (brand impersonation, typosquats and look-alikes, punycode, fake domains in subdomains, IP and encoded-IP hosts, `user@host`, shorteners, free hosting platforms, abused TLDs, redirects, encoding, ports).
- Optional online checks: SSL certificate (validity and age), domain age through RDAP, Google Safe Browsing (with an API key), all behind an SSRF guard.
- FastAPI backend (`/api/v1/analyze`, `/api/v1/report`, `/health`, OpenAPI docs), a CLI (`python -m phishscan`), and HTML and Markdown reports.
- Reproducible evaluation (`scripts/evaluate.py`) on live OpenPhish and phishunt.io feeds against Tranco, with held-out test sets.
- 55 tests, CI (3.11, 3.12, 3.13), pip-audit, CodeQL, Dependabot, Dockerfile, SECURITY.md and templates.

### Fixed (v1 bugs)
- `HTTPS://` in capitals was reported as "no HTTPS".
- Any `a.b.c.d` anywhere in the URL (e.g. a version number) counted as an IP address.
- Any `@` (even in a query string) counted as hiding the destination.
- The devcontainer started Streamlit with CSRF (XSRF) protection disabled.

### Changed
- `ANALYZER.py` renamed to `app.py` and now uses the `phishscan` engine.

## 1.0.0
- Streamlit app with five lexical checks.
