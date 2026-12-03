"""Versioned training snapshots.

train         = static 'train' + verified live URLs first seen BEFORE --live-holdout-after
test_frozen   = static frozen test set (never touched by live data)
live_holdout  = verified live URLs first seen ON/AFTER the cutoff (time-based test: "does the model
                handle URLs it could not have seen?")
"""
import hashlib
import json
import pathlib

import pandas as pd

from .pipeline import iso, utcnow


def export(conn, outdir, live_holdout_after=None, min_conf=0.8, include_weak=False):
    out = pathlib.Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    statuses = ("verified", "weak") if include_weak else ("verified",)
    q = ",".join("?" * len(statuses))
    df = pd.read_sql_query(
        f"""SELECT url_hash,url,domain,tld,source,first_seen,label,label_class,label_source,
                   label_confidence,split,features FROM urls
            WHERE status IN ({q}) AND label IS NOT NULL
              AND (label_confidence >= ? OR source='live' AND status='weak')""",
        conn, params=[*statuses, min_conf])
    feats = pd.DataFrame([json.loads(f) for f in df.pop("features")])
    df = pd.concat([df.reset_index(drop=True), feats], axis=1)

    is_live = df.split == "live"
    if live_holdout_after:
        late = df.first_seen >= live_holdout_after
        parts = {"train": df[(df.split == "train") | (is_live & ~late)],
                 "test_frozen": df[df.split == "test_frozen"],
                 "live_holdout": df[is_live & late]}
    else:
        parts = {"train": df[(df.split == "train") | is_live],
                 "test_frozen": df[df.split == "test_frozen"],
                 "live_holdout": df.iloc[0:0]}

    # leakage guard: url_hash is the primary key, but assert anyway
    seen = [set(v.url_hash) for v in parts.values()]
    assert not (seen[0] & seen[1] or seen[0] & seen[2] or seen[1] & seen[2]), "split leakage!"

    manifest = {"created": iso(utcnow()), "live_holdout_after": live_holdout_after,
                "min_conf": min_conf, "include_weak": include_weak, "files": {}}
    for name, part in parts.items():
        try:
            path = out / f"{name}.parquet"
            part.to_parquet(path, index=False)
        except ImportError:
            path = out / f"{name}.csv"
            part.to_csv(path, index=False)
        manifest["files"][path.name] = {
            "rows": len(part), "malicious": int((part.label == 1).sum()),
            "benign": int((part.label == 0).sum()),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return manifest
