"""Measure detection quality of the offline (lexical) checks on real data.

  dev set:  the OpenPhish community feed (live phishing URLs). Rules were tuned while looking at it.
  test set: the phishunt.io feed, a separate source that was NOT looked at while writing rules.
  benign:   homepages from today's Tranco list. Ranks 1..N were used to fix false positives (dev);
            ranks N+1..3N are held out and give the reported false-positive rate (test).

Usage:  python scripts/evaluate.py [--benign 500]
Writes results/evaluation.json and results/evaluation.md. Downloaded data goes to data/ (git-ignored);
phishing URLs are never committed.

Caveat: the benign set is homepages of popular sites, which is easier than real-world benign traffic
(e.g. long URLs on smaller sites), so the false-positive rate here is optimistic.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from phishscan import analyze  # noqa: E402
from phishscan.analyzer import HIGH, MEDIUM  # noqa: E402

OPENPHISH = "https://openphish.com/feed.txt"
PHISHUNT = "https://phishunt.io/feed.txt"
TRANCO = "https://tranco-list.eu/top-1m.csv.zip"


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "phishscan-evaluation"})
    with urllib.request.urlopen(req, timeout=120) as res:  # noqa: S310
        return res.read()


def load(benign_n: int):
    data = ROOT / "data"
    data.mkdir(exist_ok=True)
    phish = [u.strip() for u in fetch(OPENPHISH).decode("utf-8", "replace").splitlines() if u.strip()]
    (data / "openphish.txt").write_text("\n".join(phish), encoding="utf-8")
    test = [u.strip() for u in fetch(PHISHUNT).decode("utf-8", "replace").splitlines() if u.strip().startswith("http")]
    (data / "phishunt.txt").write_text("\n".join(test), encoding="utf-8")
    with zipfile.ZipFile(io.BytesIO(fetch(TRANCO))) as z:
        rows = csv.reader(io.TextIOWrapper(z.open(z.namelist()[0]), encoding="utf-8"))
        domains = [r[1] for _, r in zip(range(benign_n * 3), rows, strict=False)]
    benign = [f"https://{d}/" for d in domains[:benign_n]]
    benign_test = [f"https://{d}/" for d in domains[benign_n:]]
    return sorted(set(phish)), sorted(set(test) - set(phish)), benign, benign_test


def metrics(scores_phish, scores_benign, threshold):
    tp = sum(s >= threshold for s in scores_phish)
    fp = sum(s >= threshold for s in scores_benign)
    fn, tn = len(scores_phish) - tp, len(scores_benign) - fp
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"threshold": threshold, "tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(precision, 3),
            "recall": round(recall, 3), "false_positive_rate": round(fp / (fp + tn), 3) if fp + tn else 0.0,
            "f1": round(f1, 3)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--benign", type=int, default=500)
    args = ap.parse_args(argv)
    phish, test, benign, benign_test = load(args.benign)

    def score_all(urls):
        out, errors = [], 0
        for u in urls:
            try:
                out.append(analyze(u))
            except ValueError:
                errors += 1
        return out, errors

    rp, ep = score_all(phish)
    rt, et = score_all(test)
    rb, eb = score_all(benign)
    rbt, ebt = score_all(benign_test)
    sp, st, sb = [r.score for r in rp], [r.score for r in rt], [r.score for r in rb]
    sbt = [r.score for r in rbt]
    rules_phish = Counter(f.id for r in rp for f in r.findings)
    rules_benign = Counter(f.id for r in rb for f in r.findings)
    result = {
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mode": "offline lexical checks only",
        "datasets": {"dev_phishing": {"source": OPENPHISH, "urls": len(rp), "unparseable": ep},
                     "test_phishing": {"source": PHISHUNT, "urls": len(rt), "unparseable": et,
                                       "note": "held out; URLs also in the dev set removed"},
                     "benign": {"source": f"Tranco top {args.benign} homepages", "urls": len(rb), "unparseable": eb}},
        "dev": {"medium": metrics(sp, sb, MEDIUM), "high": metrics(sp, sb, HIGH)},
        "test": {"medium": metrics(st, sbt, MEDIUM), "high": metrics(st, sbt, HIGH)},
        "benign_sets": {"dev": f"Tranco ranks 1-{args.benign}", "test": f"Tranco ranks {args.benign + 1}-{3 * args.benign}",
                        "test_unparseable": ebt},
        "mean_score": {"dev_phishing": round(sum(sp) / len(sp), 1), "test_phishing": round(sum(st) / len(st), 1),
                       "benign_dev": round(sum(sb) / len(sb), 1), "benign_test": round(sum(sbt) / len(sbt), 1)},
        "rule_hit_rate": {k: {"phishing": round(rules_phish[k] / len(rp), 3),
                              "benign": round(rules_benign[k] / len(rb), 3)}
                          for k in sorted(set(rules_phish) | set(rules_benign))},
    }
    out = ROOT / "results"
    out.mkdir(exist_ok=True)
    (out / "evaluation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    md = [f"# Evaluation ({result['date'][:10]}, {result['mode']})", "",
          f"- Dev phishing: {len(rp)} URLs, OpenPhish community feed (rules were tuned on this source)",
          f"- **Held-out test phishing: {len(rt)} URLs, phishunt.io feed (not used for tuning)**",
          f"- Benign: Tranco homepages, ranks 1-{args.benign} for dev and **ranks {args.benign + 1}-{3 * args.benign} "
          f"({len(rbt)} sites) held out for test**. Popular homepages are easier than real traffic, so the FPR is "
          "optimistic.", "",
          "| Set | Threshold | Precision | Recall | False-positive rate | F1 |", "|---|---|---:|---:|---:|---:|"]
    for name in ("test", "dev"):
        for lvl, thr in (("medium", MEDIUM), ("high", HIGH)):
            m = result[name][lvl]
            md.append(f"| {name} | {lvl} (score >= {thr}) | {m['precision']} | {m['recall']} | "
                      f"{m['false_positive_rate']} | {m['f1']} |")
    ms = result["mean_score"]
    md += ["", f"Mean score: test phishing {ms['test_phishing']}, dev phishing {ms['dev_phishing']}, "
           f"benign test {ms['benign_test']}, benign dev {ms['benign_dev']}.", ""]
    (out / "evaluation.md").write_text("\n".join(md), encoding="utf-8")
    print("\n".join(md))
    return 0


if __name__ == "__main__":
    sys.exit(main())
