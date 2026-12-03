"""End-to-end test on synthetic data (no network, no Kaggle needed). Run: python tests/smoke_test.py"""
import os, random, sys, tempfile, json
from datetime import timedelta
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import pandas as pd
from urldata import db, pipeline, export, audit

random.seed(1)
tmp = tempfile.mkdtemp()
conn = db.connect(os.path.join(tmp, "t.db")); db.init(conn)

# --- synthetic Kaggle-style CSV
rows = []
for i in range(300):
    rows.append((f"good{i}.com/page{i}", "benign"))
    rows.append((f"http://{random.randint(1,255)}.{random.randint(1,255)}.1.{i}/login/verify-account.php?id={i}", "phishing"))
    rows.append((f"evil{i}.xyz/files/setup{i}.exe", "malware"))
rows += [("good0.com/page0", "benign"), ("good1.com/page1", "phishing"), ("http://bad host/x", "benign"), ("a.com", "weird")]
pd.DataFrame(rows, columns=["url", "type"]).to_csv(os.path.join(tmp, "k.csv"), index=False)
s = pipeline.load_kaggle(conn, os.path.join(tmp, "k.csv"))
print("kaggle load:", s)
assert s["duplicate"] == 2 and s["label_conflict"] == 1 and s["invalid_url"] == 1 and s["bad_label"] == 1

# --- feed + tranco
open(os.path.join(tmp, "feed.txt"), "w").write("# header\nhttp://scam-live.top/pay?token=SECRET\nhttp://late-scam.biz/a\n")
open(os.path.join(tmp, "tranco.csv"), "w").write("1,google.com\n2,wikipedia.org\n")
print("feed:", pipeline.load_feed(conn, "openphish", os.path.join(tmp, "feed.txt")))
pipeline.load_tranco(conn, os.path.join(tmp, "tranco.csv"))

# --- live submissions
t0 = pipeline.utcnow()
fake_model = lambda f: (1 if f["has_ip_host"] or f["kw_count"] > 2 else 0, 0.8, "dummy-v0")
r1 = pipeline.submit_live(conn, "http://scam-live.top/pay?token=OTHER", fake_model, now=t0)       # feed hit, query differs
assert r1["status"] == "verified", r1                                                              # sanitizing makes it match
r2 = pipeline.submit_live(conn, "https://en.wikipedia.org/wiki/Cat?utm=1", fake_model, now=t0)
r3 = pipeline.submit_live(conn, "http://late-scam.biz/a", fake_model, now=t0)                      # not in feed list yet? it IS; use new one
r4 = pipeline.submit_live(conn, "http://45.12.3.9/secure/login", fake_model, now=t0)               # model says malicious, no feed
r5 = pipeline.submit_live(conn, "http://random-new-shop.io/", fake_model, now=t0)                  # model says benign, unknown domain
r6 = pipeline.submit_live(conn, "http://random-new-shop.io/", fake_model, now=t0)                  # duplicate
assert r6["new"] is False and r6["ok"]
assert pipeline.submit_live(conn, "not a url")["ok"] is False
stored = conn.execute("SELECT url FROM urls WHERE source='live' AND url LIKE '%scam-live%'").fetchone()["url"]
assert "SECRET" not in stored and "OTHER" not in stored, stored   # privacy: no query values stored
print("stored live url:", stored)

print("verify @+1h :", pipeline.verify(conn, now=t0 + timedelta(hours=1)))
print("verify @+2d :", pipeline.verify(conn, now=t0 + timedelta(days=2)))
print("verify @+8d :", pipeline.verify(conn, now=t0 + timedelta(days=8)))
q = pipeline.review_queue(conn)
print("review queue:", [dict(x)["url"] for x in q])
assert len(q) == 1 and "45.12.3.9" in q[0]["url"]
assert pipeline.manual_label(conn, "http://45.12.3.9/secure/login", 1, "phishing", "looks like credential page", now=t0 + timedelta(days=9))

# late feed hit upgrades a 'weak' label
conn.execute("INSERT INTO feed_entries VALUES (?,?,?,?)", (pipeline.normalize("http://random-new-shop.io/", True)["hash"], "urlhaus", "malware", "x"))
print("verify late :", pipeline.verify(conn, now=t0 + timedelta(days=10)))
assert conn.execute("SELECT label FROM urls WHERE url LIKE '%random-new-shop%'").fetchone()[0] == 1

print(json.dumps(pipeline.stats(conn)["by_source_status"]))
m = export.export(conn, os.path.join(tmp, "snap"), live_holdout_after=pipeline.iso(t0 - timedelta(days=1)))
print("export:", {k: (v["rows"], v["malicious"]) for k, v in m["files"].items()})
assert m["files"]["live_holdout.parquet"]["rows"] >= 3
text = audit.run(conn, os.path.join(tmp, "audit.md"))
assert "shortcut risk" in text.lower()   # synthetic data is trivially separable, so the warning must fire
print("ALL OK")
