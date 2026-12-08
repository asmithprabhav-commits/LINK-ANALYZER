"""Combine lexical and (optional) online checks into one explainable risk report."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from . import online
from .lexical import Finding, ParsedURL, check, parse

HIGH, MEDIUM = 50, 25  # score thresholds for the risk levels


@dataclass
class Report:
    url: str
    normalized: str
    host: str
    registrable_domain: str
    score: int
    level: str            # low / medium / high
    verdict: str
    findings: list[Finding]
    checks: list[str]     # which check groups actually ran
    ssl: dict | None = None
    domain: dict | None = None
    reputation: dict | None = None
    notes: list[str] = field(default_factory=list)
    analyzed_at: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _level(score: int) -> tuple[str, str]:
    if score >= HIGH:
        return "high", "Likely phishing: do not open or enter any details."
    if score >= MEDIUM:
        return "medium", "Suspicious: verify the sender and the address before opening."
    return "low", "No strong phishing signs found by these checks (that is not a guarantee of safety)."


def analyze(url: str, online_checks: bool = False) -> Report:
    p: ParsedURL = parse(url)
    findings = check(p)
    checks = ["lexical"]
    notes: list[str] = []
    ssl_info = domain_info = reputation = None

    if online_checks and p.scheme in ("http", "https") and p.host:
        try:
            online.resolve_public(p.host, p.port or 443)
            checks.append("dns")
        except online.BlockedTarget as exc:
            notes.append(str(exc))
        except LookupError as exc:
            findings.append(Finding("dns_failure", 10, "The domain does not resolve (it may be taken down or not "
                                    "set up yet).", p.host))
            notes.append(str(exc))
        else:
            if p.scheme == "https":
                ssl_info = online.inspect_certificate(p.host, p.port or 443)
                checks.append("ssl")
                if not ssl_info.get("valid"):
                    findings.append(Finding("ssl_invalid", 30, "The HTTPS certificate failed verification.",
                                            ssl_info.get("error", "")))
                elif ssl_info["age_days"] <= 7:
                    findings.append(Finding("ssl_new", 10, f"Certificate issued only {ssl_info['age_days']} day(s) "
                                            "ago; phishing sites are often brand new.", ssl_info["not_before"]))
            if not p.is_ip:
                domain_info = online.domain_age(p.registrable)
                checks.append("rdap")
                if domain_info.get("available") and domain_info["age_days"] < 30:
                    findings.append(Finding("young_domain", 25, f"Domain registered only {domain_info['age_days']} "
                                            "day(s) ago.", domain_info["registered"]))
            reputation = online.safe_browsing(p.url)
            if reputation.get("configured"):
                checks.append("safe_browsing")
                if reputation.get("listed"):
                    findings.append(Finding("blocklisted", 100, "Listed by Google Safe Browsing as: "
                                            + ", ".join(reputation["threats"]), "Google Safe Browsing"))
            else:
                notes.append("Reputation check skipped: set GOOGLE_SAFE_BROWSING_KEY to enable it.")

    score = min(100, sum(f.points for f in findings))
    level, verdict = _level(score)
    return Report(url=p.original, normalized=p.url, host=p.host, registrable_domain=p.registrable, score=score,
                  level=level, verdict=verdict, findings=sorted(findings, key=lambda f: -f.points), checks=checks,
                  ssl=ssl_info, domain=domain_info, reputation=reputation, notes=notes,
                  analyzed_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
