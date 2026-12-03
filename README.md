# Malicious URL Detection with XAI: Data Layer

Owner: data pipeline (static datasets + live dynamic dataset).
Goal: a dataset that improves over time from live user traffic **without** training on its own mistakes.

## Quick start
```bash
pip install -r requirements.txt
python tests/smoke_test.py                       # sanity check, no downloads needed

python -m urldata init
python -m urldata load-kaggle data/raw/malicious_phish.csv      # columns: url,type
python -m urldata audit                                           # <- read reports/audit.md BEFORE modelling
python -m urldata load-tranco data/raw/tranco.csv --top-n 100000  # trusted benign domains
python -m urldata load-feed --name openphish --src https://openphish.com/feed.txt --label-class phishing --add
python -m urldata submit "http://example.com/login?x=1"           # what the website backend calls per scan
python -m urldata verify                                          # run hourly/daily (cron)
python -m urldata review                                          # disagreements needing a human
python -m urldata label "<url or hash>" --label 1 --class phishing
python -m urldata stats
python -m urldata export --out data/snapshots/v1 --live-holdout-after 2026-12-01
```
Feed URLs/formats change; verify the current OpenPhish / URLhaus / PhishTank access terms before relying on them
(some now need a key or registration). Use `--src <local file>` if you download manually.

## Lifecycle of a live URL
`submit` -> **unverified** (quarantine) -> `verify` -> **verified** (feed hit, or trusted Tranco domain) /
**weak** (no feed hit after 7 days) / **needs_review** (model and external evidence disagree) -> `label` (human) -> **verified**.
Only `verified` rows (confidence >= 0.8) are exported for training by default.

## Splits (what protects the paper's claims)
- `test_frozen`: 15% of static data chosen deterministically by URL hash. Live data can never enter it.
- `live_holdout`: verified live URLs first seen after a cutoff date; tests generalization to genuinely new URLs.
- `train`: remaining static + earlier verified live data.
Headline experiment: same model trained on static-only vs static + N weeks of verified live data, compared on `test_frozen` and `live_holdout`.

## Design decisions and tradeoffs
1. **Quarantine instead of auto-labelling with the model.** Slower growth, but avoids a feedback loop where errors reinforce themselves.
2. **Feed lag handled by waiting** (24h min before trusting "not in feed"), and late feed hits upgrade earlier weak labels.
3. **Absence from a feed != benign.** So no-feed-hit URLs get a *weak* label (conf 0.6) and are excluded from training unless `--include-weak`.
4. **Tranco trust has a known hole:** a phishing page hosted on a big shared platform (github.io, docs.google.com) looks "trusted".
   Mitigation: feeds are checked first, and model-says-malicious + trusted-domain goes to manual review. Still imperfect; state it as a limitation.
5. **Privacy:** query values are replaced by `~` and userinfo is dropped before storage; features are computed from the raw URL first. Add a consent notice on the website.
6. **SQLite now, PostgreSQL later.** Zero setup for development; schema.sql ports directly if the team deploys with concurrent writers.
7. **Dedup by normalized-URL hash**; Kaggle label conflicts (same URL, different class) are counted at load time and the first label is kept.
8. **`had_scheme` is its own feature.** Many Kaggle URLs have no scheme, so `is_https` alone would be misleading.

## Interface for the ML teammate
`submit_live(conn, url, predict_fn)` where `predict_fn(features: dict) -> (pred 0/1, confidence, model_version)`.
Feature columns are in `urldata/features.py`; `export` writes them as columns next to the labels.

## Known limitations (write these in the paper)
- Feed coverage bias: live labels are only as good as the feeds, so brand-new campaigns are under-represented.
- Verified-benign labels are mostly "popular domain" based, so the live benign class skews toward well-known sites.
- Live data volume depends on real traffic; with little traffic, simulate or backfill from feeds for the demo.
