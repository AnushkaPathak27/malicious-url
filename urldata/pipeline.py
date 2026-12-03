"""Ingestion + verification pipeline.

Lifecycle of a live URL:
  submit_live()  -> status 'unverified'  (never used for training yet)
  verify()       -> 'verified' (feed hit / trusted domain), 'weak', or flagged needs_review
  manual_label() -> 'verified' with confidence 1.0 (human in the loop)
"""
import json
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone

import pandas as pd

from .features import extract, tld_of
from .normalize import normalize

FROZEN_PCT = 15  # % of static data deterministically reserved as the frozen test set
CLASS_TO_LABEL = {"benign": 0, "phishing": 1, "malware": 1, "defacement": 1, "spam": 1, "malicious": 1}
FMT = "%Y-%m-%dT%H:%M:%SZ"

INSERT_SQL = """
INSERT OR IGNORE INTO urls
(url_hash,url,domain,tld,source,first_seen,last_seen,label,label_class,label_source,
 label_confidence,status,verified_at,model_pred,model_conf,model_version,split,features)
VALUES
(:url_hash,:url,:domain,:tld,:source,:first_seen,:last_seen,:label,:label_class,:label_source,
 :label_confidence,:status,:verified_at,:model_pred,:model_conf,:model_version,:split,:features)
"""


def utcnow():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.strftime(FMT)


def parse(s):
    return datetime.strptime(s, FMT).replace(tzinfo=timezone.utc)


def static_split(url_hash: str) -> str:
    """Deterministic by hash: same URL always lands in the same split, so reloads never leak."""
    return "test_frozen" if int(url_hash[:8], 16) % 100 < FROZEN_PCT else "train"


def _prepare(raw, sanitize):
    n = normalize(raw, sanitize_query=sanitize)
    if not n:
        return None
    try:
        feats = extract(raw)
    except ValueError:
        return None
    return {**n, "features": feats, "tld": tld_of(n["host"])}


def _record(p, **kw):
    now = kw.pop("now")
    base = dict(url_hash=p["hash"], url=p["url"], domain=p["host"], tld=p["tld"],
                first_seen=now, last_seen=now, label=None, label_class=None, label_source=None,
                label_confidence=None, status="unverified", verified_at=None, model_pred=None,
                model_conf=None, model_version=None, features=json.dumps(p["features"]))
    base.update(kw)
    return base


# ---------------------------------------------------------------- static loaders
def load_kaggle(conn, csv_path, url_col="url", type_col="type"):
    """Load a Kaggle-style CSV with columns url,type (benign/phishing/malware/defacement)."""
    df = pd.read_csv(csv_path, usecols=[url_col, type_col], dtype=str)
    stats, now = Counter(), iso(utcnow())
    for raw, typ in zip(df[url_col], df[type_col]):
        stats["rows"] += 1
        typ = str(typ).strip().lower()
        if typ not in CLASS_TO_LABEL:
            stats["bad_label"] += 1
            continue
        p = _prepare(raw, sanitize=False)
        if not p:
            stats["invalid_url"] += 1
            continue
        rec = _record(p, now=now, source="kaggle", label=CLASS_TO_LABEL[typ], label_class=typ,
                      label_source="kaggle", label_confidence=0.9, status="verified",
                      verified_at=now, split=static_split(p["hash"]))
        if conn.execute(INSERT_SQL, rec).rowcount:
            stats["inserted"] += 1
        else:
            stats["duplicate"] += 1
            old = conn.execute("SELECT label_class FROM urls WHERE url_hash=?", (p["hash"],)).fetchone()
            if old and old["label_class"] != typ:
                stats["label_conflict"] += 1   # same URL, different class: keep first, report it
    conn.commit()
    return dict(stats)


def _read_lines(src):
    if src.startswith("http"):
        req = urllib.request.Request(src, headers={"User-Agent": "urldata-research/0.1"})
        text = urllib.request.urlopen(req, timeout=60).read().decode("utf-8", "replace")
    else:
        text = open(src, encoding="utf-8", errors="replace").read()
    return [l.strip() for l in text.splitlines() if l.strip() and not l.startswith("#")]


def load_feed(conn, name, src, label_class="phishing", add_to_dataset=False):
    """Store a threat-feed locally (for verification). Optionally also add it as training data."""
    stats, now = Counter(), iso(utcnow())
    for line in _read_lines(src):
        stats["rows"] += 1
        p = _prepare(line, sanitize=True)
        if not p:
            stats["invalid_url"] += 1
            continue
        conn.execute("INSERT OR REPLACE INTO feed_entries VALUES (?,?,?,?)", (p["hash"], name, label_class, now))
        stats["feed_entries"] += 1
        if add_to_dataset:
            rec = _record(p, now=now, source=f"feed:{name}", label=1, label_class=label_class,
                          label_source=f"feed:{name}", label_confidence=0.95, status="verified",
                          verified_at=now, split=static_split(p["hash"]))
            stats["added" if conn.execute(INSERT_SQL, rec).rowcount else "already_present"] += 1
    conn.commit()
    return dict(stats)


def load_tranco(conn, csv_path, top_n=100000):
    """Tranco list: CSV without header, 'rank,domain'."""
    n = 0
    for line in open(csv_path, encoding="utf-8"):
        rank, _, dom = line.strip().partition(",")
        if not dom or not rank.isdigit() or int(rank) > top_n:
            continue
        conn.execute("INSERT OR REPLACE INTO benign_domains VALUES (?,?)", (dom.lower(), int(rank)))
        n += 1
    conn.commit()
    return {"benign_domains": n}


# ---------------------------------------------------------------- live data
def _feed_hit(conn, url_hash):
    return conn.execute("SELECT feed,label_class FROM feed_entries WHERE url_hash=? LIMIT 1", (url_hash,)).fetchone()


def _log_and_set(conn, url_hash, label, label_class, source, conf, status, note, now):
    old = conn.execute("SELECT label FROM urls WHERE url_hash=?", (url_hash,)).fetchone()
    conn.execute("""UPDATE urls SET label=?, label_class=?, label_source=?, label_confidence=?,
                    status=?, needs_review=0, review_reason=NULL, verified_at=? WHERE url_hash=?""",
                 (label, label_class, source, conf, status, iso(now), url_hash))
    conn.execute("INSERT INTO label_log (url_hash,ts,old_label,new_label,label_source,note) VALUES (?,?,?,?,?,?)",
                 (url_hash, iso(now), old["label"] if old else None, label, source, note))


def submit_live(conn, raw_url, predict_fn=None, now=None):
    """Called by the website backend for every URL a user scans.

    predict_fn(features_dict) -> (pred 0/1, confidence, model_version)  [optional, from the ML teammate]
    """
    now = now or utcnow()
    p = _prepare(raw_url, sanitize=True)
    if not p:
        return {"ok": False, "reason": "invalid_url"}
    row = conn.execute("SELECT status,label FROM urls WHERE url_hash=?", (p["hash"],)).fetchone()
    if row:
        conn.execute("UPDATE urls SET times_seen=times_seen+1, last_seen=? WHERE url_hash=?", (iso(now), p["hash"]))
        conn.commit()
        return {"ok": True, "new": False, "status": row["status"], "label": row["label"], "url_hash": p["hash"]}
    pred = conf = ver = None
    if predict_fn:
        pred, conf, ver = predict_fn(p["features"])
    rec = _record(p, now=iso(now), source="live", split="live",
                  model_pred=pred, model_conf=conf, model_version=ver)
    conn.execute(INSERT_SQL, rec)
    hit = _feed_hit(conn, p["hash"])          # instant verification if a feed already knows it
    if hit:
        _log_and_set(conn, p["hash"], 1, hit["label_class"], f"feed:{hit['feed']}", 0.95, "verified", "feed hit at submit", now)
    conn.commit()
    return {"ok": True, "new": True, "status": "verified" if hit else "unverified", "url_hash": p["hash"]}


def _trusted(conn, host):
    host = host[4:] if host.startswith("www.") else host
    parts = host.split(".")
    cands = [".".join(parts[i:]) for i in range(len(parts) - 1)]
    if not cands:
        return False
    q = ",".join("?" * len(cands))
    return conn.execute(f"SELECT 1 FROM benign_domains WHERE domain IN ({q}) LIMIT 1", cands).fetchone() is not None


def _flag(conn, url_hash, reason):
    conn.execute("UPDATE urls SET needs_review=1, review_reason=? WHERE url_hash=?", (reason, url_hash))


def verify(conn, min_age_hours=24, max_wait_days=7, now=None):
    """Scheduled job (e.g. hourly/daily cron). Promotes live URLs out of quarantine."""
    now = now or utcnow()
    out = Counter()
    rows = conn.execute("""SELECT * FROM urls WHERE source='live' AND needs_review=0
                           AND status IN ('unverified','weak')""").fetchall()
    for r in rows:
        h, age = r["url_hash"], now - parse(r["first_seen"])
        hit = _feed_hit(conn, h)
        if hit:   # feed lag means this can also upgrade an earlier 'weak' benign label
            _log_and_set(conn, h, 1, hit["label_class"], f"feed:{hit['feed']}", 0.95, "verified", "feed hit", now)
            out["feed_malicious"] += 1
            continue
        if r["status"] == "weak":
            continue
        if age < timedelta(hours=min_age_hours):
            out["too_new"] += 1
        elif _trusted(conn, r["domain"]):
            if r["model_pred"] == 1:
                _flag(conn, h, "model_malicious_but_trusted_domain"); out["flagged_review"] += 1
            else:
                _log_and_set(conn, h, 0, "benign", "tranco_domain", 0.85, "verified", "trusted domain, no feed hit", now)
                out["benign_trusted"] += 1
        elif age >= timedelta(days=max_wait_days):
            if r["model_pred"] == 1:
                _flag(conn, h, "model_malicious_no_feed_hit"); out["flagged_review"] += 1
            else:
                _log_and_set(conn, h, 0, "benign", "no_feed_hit", 0.6, "weak", f"no feed hit after {max_wait_days}d", now)
                out["weak_benign"] += 1
        else:
            out["waiting"] += 1
    conn.commit()
    return dict(out)


def review_queue(conn, limit=50):
    return conn.execute("""SELECT url_hash,url,model_pred,model_conf,review_reason,first_seen FROM urls
                           WHERE needs_review=1 ORDER BY first_seen LIMIT ?""", (limit,)).fetchall()


def manual_label(conn, url_or_hash, label, label_class=None, note="", now=None):
    now = now or utcnow()
    h = url_or_hash
    if len(h) != 64:
        n = normalize(url_or_hash, sanitize_query=True)
        h = n["hash"] if n else None
    if not h or not conn.execute("SELECT 1 FROM urls WHERE url_hash=?", (h,)).fetchone():
        return False
    label_class = label_class or ("benign" if label == 0 else "malicious")
    _log_and_set(conn, h, label, label_class, "manual", 1.0, "verified", note or "manual review", now)
    conn.commit()
    return True


def stats(conn):
    q = lambda sql: [dict(r) for r in conn.execute(sql)]
    return {
        "by_source_status": q("SELECT source,status,COUNT(*) n FROM urls GROUP BY 1,2 ORDER BY 1,2"),
        "by_split_label": q("SELECT split,label,COUNT(*) n FROM urls GROUP BY 1,2 ORDER BY 1,2"),
        "needs_review": conn.execute("SELECT COUNT(*) FROM urls WHERE needs_review=1").fetchone()[0],
        "feed_entries": conn.execute("SELECT COUNT(*) FROM feed_entries").fetchone()[0],
        "benign_domains": conn.execute("SELECT COUNT(*) FROM benign_domains").fetchone()[0],
    }
