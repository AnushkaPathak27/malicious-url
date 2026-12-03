"""Dataset audit: run this on the Kaggle data BEFORE anyone trains a model.
The main question: can a single trivial feature separate the classes? If yes, high accuracy
may come from dataset artifacts (e.g. benign URLs mostly lacking a path) rather than real
malicious-URL patterns, and the paper's accuracy claims would be inflated."""
import json
import pathlib

import pandas as pd
from sklearn.metrics import roc_auc_score


def run(conn, out_path="reports/audit.md", source="kaggle"):
    df = pd.read_sql_query(
        "SELECT url,tld,label,label_class,features FROM urls WHERE source=? AND label IS NOT NULL", conn, params=[source])
    if df.empty:
        return "No labelled rows for source=%s" % source
    feats = pd.DataFrame([json.loads(f) for f in df.pop("features")])
    df = pd.concat([df, feats], axis=1)
    L = []
    L.append(f"# Dataset audit (source = {source})\n")
    L.append(f"Rows: **{len(df):,}**  |  malicious share: **{df.label.mean():.1%}**\n")
    L.append("## Class distribution\n")
    L.append(df.label_class.value_counts().to_frame("rows").assign(share=lambda d: (d.rows / len(df)).round(3)).to_markdown() + "\n")
    L.append("## Basic profile by binary label (0 = benign, 1 = malicious)\n")
    prof = df.groupby("label")[["had_scheme", "is_https", "url_len", "path_len", "path_depth", "query_len", "has_ip_host", "kw_count"]].mean().round(3)
    L.append(prof.to_markdown() + "\n")
    L.append("## Single-feature separability (ROC-AUC; 0.5 = useless, 1.0 / 0.0 = perfect separator)\n")
    num = feats.select_dtypes("number").columns
    rows = []
    for c in num:
        if df[c].nunique() > 1:
            a = roc_auc_score(df.label, df[c])
            rows.append((c, round(a, 3), round(abs(a - 0.5) * 2, 3)))
    sep = pd.DataFrame(rows, columns=["feature", "auc", "strength"]).sort_values("strength", ascending=False)
    L.append(sep.head(12).to_markdown(index=False) + "\n")
    worrying = sep[(sep.auc > 0.9) | (sep.auc < 0.1)]
    if len(worrying):
        L.append("**WARNING: shortcut risk** - these single features almost separate the classes on their own: "
                 + ", ".join(worrying.feature) + ". Models may learn this artifact instead of real signal; "
                 "check performance on live/external data before trusting headline accuracy.\n")
    else:
        L.append("No single feature separates the classes above 0.9 AUC.\n")
    L.append("## Top TLDs by class share (malicious vs benign)\n")
    tld = pd.crosstab(df.tld, df.label, normalize="columns").round(3)
    tld["gap"] = (tld.get(1, 0) - tld.get(0, 0)).abs()
    L.append(tld.sort_values("gap", ascending=False).head(10).to_markdown() + "\n")
    text = "\n".join(L)
    path = pathlib.Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return text
