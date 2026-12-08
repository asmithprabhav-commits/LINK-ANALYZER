"""Offline checks that look only at the URL text. Every rule returns explainable findings."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

import tldextract

# Bundled Public Suffix List snapshot: deterministic and works offline.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# Brands commonly impersonated, mapped to the registrable domains they really use.
BRANDS = {
    "paypal": {"paypal.com", "paypal.me"},
    "apple": {"apple.com", "icloud.com", "cdn-apple.com", "apple-dns.net", "mzstatic.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "sharepoint.com",
                  "office365.com", "office.net", "msn.com", "azure.com", "windows.net", "bing.com"},
    "google": {"google.com", "gmail.com", "youtube.com", "google.co.in", "google-analytics.com", "googleapis.com",
               "gstatic.com", "googleusercontent.com", "googlevideo.com", "googletagmanager.com"},
    "amazon": {"amazon.com", "amazon.in", "amazonaws.com", "media-amazon.com", "amazon-adsystem.com",
               "ssl-images-amazon.com", "amazonvideo.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "facebook.net", "fbcdn.net"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "linkedin": {"linkedin.com"},
    "github": {"github.com", "github.io"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"},
    "hdfc": {"hdfcbank.com", "hdfc.bank.in"},
    "icici": {"icicibank.com", "icici.bank.in"},
    "paytm": {"paytm.com"},
    "roblox": {"roblox.com"},
    "steamcommunity": {"steamcommunity.com", "steampowered.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "kucoin": {"kucoin.com"},
    "metamask": {"metamask.io"},
    "trustwallet": {"trustwallet.com"},
    "dhl": {"dhl.com", "dhl.de", "dhl.co.in"},
    "fedex": {"fedex.com"},
    "usps": {"usps.com"},
    "aramex": {"aramex.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "dropbox": {"dropbox.com"},
    "adobe": {"adobe.com", "adobe.io", "adobe.net"},
    "telegram": {"telegram.org", "t.me", "telegram.me"},
    "discord": {"discord.com", "discord.gg"},
    "yahoo": {"yahoo.com"},
}
# Other words that stand for a brand above (matched as whole words)
ALIASES = {"icloud": "apple", "appleid": "apple", "itunes": "apple", "office365": "microsoft", "outlook": "microsoft",
           "onedrive": "microsoft", "sharepoint": "microsoft", "hotmail": "microsoft", "gmail": "google",
           "steam": "steamcommunity"}
# Platforms that host anyone's content on their own domain. Legitimate developers use them too,
# so this is only a weak signal, but in 2025-26 phishing feeds most URLs live on these.
FREE_HOSTING = {"pages.dev", "workers.dev", "vercel.app", "netlify.app", "github.io", "gitbook.io", "weebly.com",
                "wixsite.com", "blogspot.com", "framer.app", "framer.website", "square.site", "bolt.host",
                "trycloudflare.com", "web.app", "firebaseapp.com", "glitch.me", "onrender.com", "r2.dev",
                "webflow.io", "godaddysites.com", "replit.app", "repl.co", "surge.sh", "herokuapp.com",
                "azurewebsites.net", "000webhostapp.com", "ipfs.io", "dweb.link", "fleek.co", "carrd.co",
                "notion.site", "sites.google.com", "forms.gle", "jimdosite.com", "mystrikingly.com", "tilda.ws"}
FAKE_TLD_LABELS = {"com", "net", "org", "gov", "edu", "co"}
# Suffixes where big brands really run country/infrastructure sites (amazon.de, yahoo.co.jp, adobe.io).
# A brand name on any other suffix (e.g. roblox.com.ss) is still treated as impersonation.
BRAND_MARKET_SUFFIXES = {"com", "net", "org", "io", "dev", "me", "de", "fr", "it", "es", "nl", "se", "pl", "ch",
                         "at", "be", "ie", "cn", "jp", "co.jp", "in", "co.in", "co.uk", "uk", "ca", "com.au", "com.br",
                         "com.mx", "co.kr", "com.sg", "ae", "sa", "com.tr", "ru"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "rebrand.ly", "cutt.ly",
              "shorturl.at", "rb.gy", "s.id", "tiny.cc", "t.ly"}
# Top-level domains that abuse reports repeatedly rank high for phishing/spam. A weak signal on its own.
ABUSED_TLDS = {"zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "country", "kim", "work",
               "rest", "fit", "support", "cam", "icu", "shop", "online", "store", "site", "cc", "buzz", "monster",
               "cfd", "sbs", "bond"}
SENSITIVE_WORDS = {"login", "signin", "verify", "verification", "secure", "account", "update", "banking",
                   "wallet", "password", "confirm", "suspend", "suspended", "unlock", "billing", "kyc"}
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


@dataclass
class Finding:
    id: str
    points: int
    message: str
    evidence: str = ""


@dataclass
class ParsedURL:
    original: str
    url: str
    scheme: str
    host: str
    port: int | None
    path: str
    query: str
    userinfo: str
    subdomain: str
    domain: str          # registrable label, e.g. "paypal" in login.paypal.co.uk
    suffix: str          # public suffix, e.g. "co.uk"
    registrable: str     # e.g. "paypal.co.uk"
    is_ip: bool


def parse(url: str) -> ParsedURL:
    raw = url.strip()
    if not raw:
        raise ValueError("empty URL")
    candidate = raw if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", raw) else "http://" + raw
    parts = urlsplit(candidate)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").rstrip(".").lower()
    if scheme in ("http", "https") and not host:
        raise ValueError("URL has no host")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("invalid port") from exc
    userinfo = parts.netloc.rsplit("@", 1)[0] if "@" in parts.netloc else ""
    is_ip = _is_ip(host)
    ext = _EXTRACT(host) if host and not is_ip else None
    return ParsedURL(
        original=raw, url=candidate, scheme=scheme, host=host, port=port, path=parts.path, query=parts.query,
        userinfo=userinfo,
        subdomain=ext.subdomain if ext else "", domain=ext.domain if ext else host,
        suffix=ext.suffix if ext else "", registrable=(ext.top_domain_under_public_suffix if ext else host) or host,
        is_ip=is_ip,
    )


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        # decimal/hex encoded IPv4 such as http://3232235777/ is also an IP in disguise
        return bool(re.fullmatch(r"(0x[0-9a-f]+|\d{8,10})", host))


def _levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _tokens(text: str) -> set[str]:
    return {t for t in re.split(r"[^a-z0-9]+", text.lower()) if t}


def check(p: ParsedURL) -> list[Finding]:
    f: list[Finding] = []
    if p.scheme in ("javascript", "data", "vbscript", "file"):
        f.append(Finding("dangerous_scheme", 60, f"Uses the '{p.scheme}:' scheme, which can run code or load local data.",
                         p.scheme))
        return f
    if p.is_ip:
        f.append(Finding("ip_host", 30, "Uses a raw IP address instead of a domain name.", p.host))
    if p.userinfo:
        f.append(Finding("userinfo_at", 25, "Contains '@' before the host: the browser ignores everything before it, "
                         "hiding the real destination.", p.userinfo))
    if p.scheme == "http":
        f.append(Finding("no_https", 10, "Does not use HTTPS, so the connection is not encrypted.", "http"))
    if p.host.startswith("xn--") or ".xn--" in p.host or any(ord(c) > 127 for c in p.host):
        f.append(Finding("idn_host", 20, "Internationalised (punycode) domain: can imitate a familiar name with "
                         "look-alike characters.", p.host))
    if p.port and p.port not in (80, 443):
        f.append(Finding("nonstandard_port", 10, f"Uses an unusual port ({p.port}).", str(p.port)))

    if not p.is_ip:
        reg = p.registrable
        official = {d for ds in BRANDS.values() for d in ds}
        host_plus = p.host if p.host.endswith(tuple("." + d for d in FREE_HOSTING)) or p.host in FREE_HOSTING else ""
        if host_plus or any((p.host + p.path).startswith(d) for d in ("sites.google.com/", "docs.google.com/forms")):
            f.append(Finding("free_hosting", 15, "Hosted on a free site/app platform where anyone can publish "
                             "(common for short-lived phishing pages).", reg))
        sub_labels = set(p.subdomain.split("."))
        if p.domain in FAKE_TLD_LABELS or sub_labels & FAKE_TLD_LABELS:
            f.append(Finding("domain_in_subdomain", 25, "Puts what looks like another domain name in front of the "
                             "real one, so the address seems to belong to a different site.", p.host))
        if reg in SHORTENERS:
            f.append(Finding("shortener", 15, "Link shortener: the real destination is hidden until you click.", reg))
        if p.suffix.split(".")[-1] in ABUSED_TLDS:
            f.append(Finding("abused_tld", 10, f"The .{p.suffix.split('.')[-1]} top-level domain is frequently "
                             "abused for phishing.", p.suffix))
        labels = [x for x in p.subdomain.split(".") if x and x != "www"]
        if len(labels) >= 3:
            f.append(Finding("deep_subdomain", 10, f"{len(labels)} levels of subdomain, a common way to push the "
                             "real domain out of view.", p.subdomain))
        hyphens = 0 if p.domain.startswith("xn--") else p.domain.count("-")
        if hyphens:
            f.append(Finding("hyphenated_domain", 5 if hyphens < 3 else 10,
                             f"Domain name contains {hyphens} hyphen(s).", p.domain))
        brand_names = set(BRANDS) | set(ALIASES)
        # the brand's own name on an ordinary TLD (amazon.de, yahoo.co.jp) is almost always the brand itself
        own_cc_domain = p.domain in brand_names and p.suffix in BRAND_MARKET_SUFFIXES
        if reg not in official and not own_cc_domain:
            text_tokens = _tokens(p.subdomain) | _tokens(p.domain) | _tokens(unquote(p.path))
            text_tokens |= {ALIASES[t] for t in text_tokens if t in ALIASES}
            glued = (p.subdomain + "." + p.domain).lower()
            for brand in BRANDS:
                # exact word ("paypal-login.com", "paypal.evil.com") or brand glued to a phishing word
                # ("paypalsecure.com"); plain look-alikes ("applebees.com") are left alone
                if brand in text_tokens or (brand in glued and any(w in glued for w in SENSITIVE_WORDS)):
                    f.append(Finding("brand_impersonation", 30, f"Mentions '{brand}' but the site is {reg}, "
                                     f"not an official {brand} domain.", brand))
                    break
            else:
                label = p.domain.translate(HOMOGLYPHS)
                for brand in BRANDS:
                    dist = _levenshtein(label, brand)
                    if label == brand or (len(brand) >= 5 and 0 < dist <= (1 if len(brand) < 8 else 2)):
                        f.append(Finding("typosquat", 30, f"'{p.domain}' looks like '{brand}' (typo or look-alike "
                                         "characters).", p.domain))
                        break

    words = sorted((_tokens(p.host) | _tokens(unquote(p.path)) | _tokens(unquote(p.query))) & SENSITIVE_WORDS)
    if words:
        f.append(Finding("sensitive_words", min(15, 5 * len(words)), "Contains words typical of credential "
                         "phishing.", ", ".join(words)))
    if len(p.original) > 75:
        f.append(Finding("long_url", 5, f"URL is unusually long ({len(p.original)} characters).", str(len(p.original))))
    if re.search(r"(?:^|[?&])[a-z_]*(?:url|redirect|next|return|goto|dest)[a-z_]*=(?:https?%3a|https?:)",
                 p.query, re.I) or "//" in p.path.lstrip("/"):
        f.append(Finding("embedded_redirect", 10, "Carries another URL inside it (possible open redirect).",
                         p.query[:80] or p.path[:80]))
    if len(re.findall(r"%[0-9a-f]{2}", p.host + p.path, re.I)) >= 5:
        f.append(Finding("heavy_encoding", 10, "Heavily percent-encoded, which can hide the real text.", ""))
    return f
