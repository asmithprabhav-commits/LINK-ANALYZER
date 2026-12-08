# Phishing URL Analyzer (`phishscan`)

Explainable phishing detection for URLs. It scores a link from 0 to 100 using **lexical checks** (instant, offline) and **optional online checks**: the SSL certificate, the domain's registration age through RDAP, and Google Safe Browsing reputation. Every point of the score comes with a reason and the evidence behind it. It runs as a **FastAPI** service, a **command-line tool** or a **Streamlit** web page, and produces JSON, Markdown or HTML security reports.

**Measured on live phishing data** (held-out set, 8 Dec 2026): at the *medium* threshold, **98.4% precision, 62.4% recall and 0.8% false positives**. See [Evaluation](#evaluation) for exactly what that means and where it falls short.

---

## Problem

Phishing links are the most common way into accounts. People can't tell `paypal.com.secure-login.top` or `micros0ft.com` from the real thing at a glance, and today most phishing pages sit on free platforms such as Cloudflare Pages or Vercel, behind valid HTTPS. A single "is it HTTPS?" rule says nothing useful.

## Solution

`phishscan` checks the parts of a URL that attackers manipulate, and explains each finding:

- **Who really owns it:** the registrable domain (via the Public Suffix List), brand impersonation in the subdomain or path, typosquats and look-alike characters, punycode, a fake domain placed in the subdomain, and raw IPs (including decimal-encoded ones).
- **How it hides:** `user@host` tricks, link shorteners, free hosting platforms, open-redirect parameters, heavy encoding and unusual ports.
- **How trustworthy it is right now** (online, optional): certificate validity and age, domain age, and blocklist status.

The score is the sum of rule points, capped at 100. **High** is a score of 50 or more ("likely phishing") and **medium** is 25 or more ("suspicious").

---

## Architecture

```mermaid
flowchart LR
    IN[URL] --> P[parse<br/>scheme · host · PSL registrable domain]
    P --> L[lexical rules<br/>brand · typosquat · IDN · IP · '@' · hosting · TLD · keywords · redirect]
    P -->|online=true| G{SSRF guard<br/>public IPs only}
    G --> S[SSL certificate<br/>validity · age]
    G --> R[RDAP<br/>domain age]
    G --> B[Google Safe Browsing<br/>if key set]
    L --> SC[score 0-100 + findings]
    S --> SC
    R --> SC
    B --> SC
    SC --> OUT[JSON · Markdown · HTML report]
    OUT --> API[FastAPI /api/v1]
    OUT --> CLI[python -m phishscan]
    OUT --> UI[Streamlit app]
```

| Module | Responsibility |
|---|---|
| `phishscan/lexical.py` | URL parsing and the offline rules |
| `phishscan/online.py` | SSRF guard, certificate inspection, RDAP domain age, Safe Browsing |
| `phishscan/analyzer.py` | Combines findings into a `Report` (score, level, verdict) |
| `phishscan/report.py` | Markdown and HTML reports (untrusted text is escaped) |
| `phishscan/api.py` | FastAPI app with OpenAPI docs at `/docs` |
| `app.py` | Streamlit front end |
| `scripts/evaluate.py` | Reproducible evaluation on live public feeds |

---

## Getting started

Requires Python 3.11 or newer (current FastAPI releases need it).

```bash
git clone https://github.com/asmithprabhav-commits/LINK-ANALYZER.git
cd LINK-ANALYZER
pip install -r requirements.txt          # API and command line
pip install -r requirements-ui.txt       # also the Streamlit page
```

**Command line**

```bash
python -m phishscan "http://paypal-login-verify.com/account"
# 60/100 HIGH  Likely phishing: do not open or enter any details.
#   +30  brand_impersonation  Mentions 'paypal' but the site is paypal-login-verify.com, not an official paypal domain.
#   +15  sensitive_words      Contains words typical of credential phishing.
#   +10  no_https             Does not use HTTPS, so the connection is not encrypted.
#   +5   hyphenated_domain    Domain name contains 2 hyphen(s).

python -m phishscan https://example.com --online --format json   # also SSL / RDAP / reputation
```

The exit code is 1 for a high-risk URL, so the tool can gate scripts and CI.

**API**

```bash
uvicorn phishscan.api:app --reload      # interactive docs: http://127.0.0.1:8000/docs
```

**Web page**

```bash
streamlit run app.py
```

**Docker (API)**

```bash
docker build -t phishscan . && docker run -p 8000:8000 phishscan
```

**Optional:** to enable the reputation check, copy `.env.example` and set `GOOGLE_SAFE_BROWSING_KEY` (free from the Google Cloud console). Without a key the check is skipped, and the report says so.

---

## API

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Status and version |
| `POST` | `/api/v1/analyze` | Body `{"url": "...", "online": false}` returns a JSON report |
| `GET` | `/api/v1/analyze?url=...&online=false` | Same, as a GET |
| `GET` | `/api/v1/report?url=...&format=html\|markdown\|json` | Downloadable security report |

URLs are limited to 2048 characters. Invalid input returns **422**. Example response (shortened):

```json
{
  "url": "https://secure.paypalsecure.xyz/login",
  "registrable_domain": "paypalsecure.xyz",
  "score": 50, "level": "high",
  "findings": [
    {"id": "brand_impersonation", "points": 30, "message": "Mentions 'paypal' but the site is paypalsecure.xyz ...", "evidence": "paypal"},
    {"id": "abused_tld", "points": 10, "message": "The .xyz top-level domain is frequently abused for phishing.", "evidence": "xyz"},
    {"id": "sensitive_words", "points": 10, "message": "Contains words typical of credential phishing.", "evidence": "login, secure"}
  ],
  "checks": ["lexical"]
}
```

### Rules

| Rule | Points | Signal |
|---|---:|---|
| `blocklisted` | 100 | Listed by Google Safe Browsing (online) |
| `dangerous_scheme` | 60 | `javascript:`, `data:`, `vbscript:` or `file:` |
| `ip_host` | 30 | Raw IP instead of a domain (also decimal or hex) |
| `brand_impersonation` | 30 | Known brand in the host or path, but not the brand's domain |
| `typosquat` | 30 | Domain one or two edits away from a brand, or using look-alike characters (`paypa1`) |
| `ssl_invalid` | 30 | Certificate fails verification (online) |
| `userinfo_at` | 25 | `user@host`: everything before `@` is ignored by the browser |
| `domain_in_subdomain` | 25 | A fake domain placed before the real one (`roblox.com.login-check.ru`) |
| `young_domain` | 25 | Domain registered less than 30 days ago (online, RDAP) |
| `idn_host` | 20 | Punycode or non-ASCII domain (homograph risk) |
| `free_hosting` | 15 | Free site or app platform where anyone can publish |
| `shortener` | 15 | Link shortener hides the destination |
| `sensitive_words` | 5 each, up to 15 | login, verify, account, password and similar |
| `no_https`, `nonstandard_port`, `deep_subdomain`, `abused_tld`, `embedded_redirect`, `heavy_encoding`, `ssl_new`, `dns_failure` | 10 | Weaker signals |
| `hyphenated_domain`, `long_url` | 5 (10 for 3 or more hyphens) | Weak signals |

---

## Evaluation

`python scripts/evaluate.py` downloads fresh data and measures the **offline lexical checks only**:

- **Dev phishing:** the [OpenPhish community feed](https://openphish.com/feed.txt). The rules were tuned while looking at this source.
- **Held-out test phishing:** the [phishunt.io feed](https://phishunt.io/feed.txt), a separate source *not* used for tuning.
- **Benign:** [Tranco](https://tranco-list.eu/) homepages. Ranks 1–500 were used to fix false positives; **ranks 501–1500 are held out** and give the reported false-positive rate.

Results from 8 Dec 2026 ([`results/evaluation.md`](results/evaluation.md)):

| Set | Threshold | Precision | Recall | False-positive rate | F1 |
|---|---|---:|---:|---:|---:|
| **test** (790 phishing, 1000 benign) | medium (≥ 25) | **0.984** | **0.624** | **0.008** | **0.764** |
| test | high (≥ 50) | 1.000 | 0.141 | 0.000 | 0.246 |
| dev (300 phishing, 500 benign) | medium (≥ 25) | 1.000 | 0.437 | 0.000 | 0.608 |
| dev | high (≥ 50) | 1.000 | 0.060 | 0.000 | 0.113 |

**Before and after.** The original v1 scanner, scored on the same data:
- **v1 "caution"** (any finding): recall 0.68, but it flagged **8.6%** of legitimate popular sites.
- **v1 "high risk"** (score 40 or more): caught 0.1% of phishing.

**v2 at medium** keeps similar recall with a false-positive rate about 10× lower, and every flag comes with a reason.

**Read these numbers carefully:**
- **Recall is limited.** Lexical checks miss about 38% of held-out phishing, mostly random-named pages on free hosting platforms with no brand name in the URL. Catching those needs the online checks or page-content analysis.
- **The high threshold is strict:** it rarely fires, but when it does it has always been right on this data.
- **The false-positive rate is optimistic,** because homepages of popular sites are easier than real-world traffic.
- **Feeds change hourly,** so a re-run gives different numbers. The phishing URLs are never committed: `data/` is git-ignored.

---

## Testing

```bash
pip install -r requirements-dev.txt -r requirements-ui.txt
pytest -v
```

**55 tests:**
- **Parsing and validation.**
- **Regression tests for v1 bugs:** `HTTPS://` in capitals, version numbers mistaken for IPs, and `@` in query strings.
- **Every rule**, plus legitimate domains that must not be flagged.
- **Score levels and the score cap.**
- **Online checks with mocked network:** SSRF guard, invalid certificate, young domain, blocklist, DNS failure, RDAP parsing, Safe Browsing request format.
- **Report escaping, CLI exit codes, API endpoints and validation.**
- **The Streamlit page,** run headlessly with `streamlit.testing`.

CI runs everything on Python 3.11, 3.12 and 3.13, plus `ruff`, a `pip-audit` dependency scan, CodeQL code scanning, and a Docker build with an API smoke test.

Latest local run: `55 passed` (Python 3.12, Windows). The API was also checked under uvicorn with real HTTP requests. The Docker image is built only in CI, because Docker isn't installed on the author's machine.

---

## Security considerations

- **No browsing:** nothing in a URL is ever opened or rendered. Online checks only perform a TLS handshake, an RDAP lookup and a Safe Browsing API call.
- **SSRF protection:** before any connection, the host is resolved and **every address must be public**. Private, loopback, link-local and reserved ranges are refused unless `PHISHSCAN_ALLOW_PRIVATE=1` is set.
- **Untrusted input:** URLs are capped at 2048 characters, report output is HTML-escaped, and the API key is read only from the environment and never echoed.
- **A public deployment needs more:** put a rate limiter and HTTPS in front of the API.

## Limitations

- **A heuristic aid, not a verdict.** "Low" means no strong signs were found, not that a link is safe.
- **Hand-curated lists** of brands, hosting platforms and abused TLDs need maintaining, and miss new brands.
- **No page-content analysis** (forms, logos, scripts), which is where many free-hosting phishing pages give themselves away.
- **RDAP coverage varies by TLD.** Some country-code registries don't publish registration dates.

## Future improvements

- Optional content analysis (does the page ask for a password?) in a sandboxed fetcher
- A small trained model over these features, compared against the rule-based score
- Caching and rate limiting for the online checks

---

## Contributing

Issues and pull requests are welcome. When reporting a false result, please **defang** the URL (`hxxp://example[.]com`). If you change rules, include before-and-after numbers from `scripts/evaluate.py` in the PR. See [SECURITY.md](SECURITY.md) for vulnerability reports, and [CHANGELOG.md](CHANGELOG.md) for what changed in each version.
