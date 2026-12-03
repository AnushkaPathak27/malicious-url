import argparse
import json

from . import audit, db, export, pipeline


def main():
    ap = argparse.ArgumentParser(prog="urldata")
    ap.add_argument("--db", default="data/urls.db")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    p = sub.add_parser("load-kaggle"); p.add_argument("csv"); p.add_argument("--url-col", default="url"); p.add_argument("--type-col", default="type")
    p = sub.add_parser("load-feed"); p.add_argument("--name", required=True); p.add_argument("--src", required=True, help="file path or URL")
    p.add_argument("--label-class", default="phishing"); p.add_argument("--add", action="store_true", help="also add feed URLs to the dataset")
    p = sub.add_parser("load-tranco"); p.add_argument("csv"); p.add_argument("--top-n", type=int, default=100000)
    p = sub.add_parser("submit"); p.add_argument("url")
    p = sub.add_parser("verify"); p.add_argument("--min-age-hours", type=int, default=24); p.add_argument("--max-wait-days", type=int, default=7)
    sub.add_parser("review")
    p = sub.add_parser("label"); p.add_argument("url_or_hash"); p.add_argument("--label", type=int, choices=[0, 1], required=True)
    p.add_argument("--class", dest="cls"); p.add_argument("--note", default="")
    sub.add_parser("stats")
    p = sub.add_parser("audit"); p.add_argument("--out", default="reports/audit.md"); p.add_argument("--source", default="kaggle")
    p = sub.add_parser("export"); p.add_argument("--out", required=True); p.add_argument("--live-holdout-after")
    p.add_argument("--min-conf", type=float, default=0.8); p.add_argument("--include-weak", action="store_true")
    a = ap.parse_args()

    conn = db.connect(a.db)
    db.init(conn)
    if a.cmd == "init":
        print("database ready:", a.db)
    elif a.cmd == "load-kaggle":
        print(json.dumps(pipeline.load_kaggle(conn, a.csv, a.url_col, a.type_col), indent=2))
    elif a.cmd == "load-feed":
        print(json.dumps(pipeline.load_feed(conn, a.name, a.src, a.label_class, a.add), indent=2))
    elif a.cmd == "load-tranco":
        print(json.dumps(pipeline.load_tranco(conn, a.csv, a.top_n)))
    elif a.cmd == "submit":
        print(json.dumps(pipeline.submit_live(conn, a.url)))
    elif a.cmd == "verify":
        print(json.dumps(pipeline.verify(conn, a.min_age_hours, a.max_wait_days)))
    elif a.cmd == "review":
        for r in pipeline.review_queue(conn):
            print(dict(r))
    elif a.cmd == "label":
        print("ok" if pipeline.manual_label(conn, a.url_or_hash, a.label, a.cls, a.note) else "url not found")
    elif a.cmd == "stats":
        print(json.dumps(pipeline.stats(conn), indent=2))
    elif a.cmd == "audit":
        print(audit.run(conn, a.out, a.source))
    elif a.cmd == "export":
        print(json.dumps(export.export(conn, a.out, a.live_holdout_after, a.min_conf, a.include_weak), indent=2))


if __name__ == "__main__":
    main()
