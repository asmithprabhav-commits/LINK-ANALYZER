# Evaluation (2026-12-08, offline lexical checks only)

- Dev phishing: 300 URLs, OpenPhish community feed (rules were tuned on this source)
- **Held-out test phishing: 790 URLs, phishunt.io feed (not used for tuning)**
- Benign: Tranco homepages, ranks 1-500 for dev and **ranks 501-1500 (1000 sites) held out for test**. Popular homepages are easier than real traffic, so the FPR is optimistic.

| Set | Threshold | Precision | Recall | False-positive rate | F1 |
|---|---|---:|---:|---:|---:|
| test | medium (score >= 25) | 0.984 | 0.624 | 0.008 | 0.764 |
| test | high (score >= 50) | 1.0 | 0.141 | 0.0 | 0.246 |
| dev | medium (score >= 25) | 1.0 | 0.437 | 0.0 | 0.608 |
| dev | high (score >= 50) | 1.0 | 0.06 | 0.0 | 0.113 |

Mean score: test phishing 28.8, dev phishing 20.1, benign test 0.7, benign dev 0.8.
