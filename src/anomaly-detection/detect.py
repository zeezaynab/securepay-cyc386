#!/usr/bin/env python3
"""Score SecurePay request logs with a trained Isolation Forest and list anomalies.

    python detect.py --model model.joblib --logs some-logs.jsonl [--top 20]

Prints the most anomalous requests (highest outlier score) with their endpoint/status,
and — if the logs carry correlated security events — whether each flagged request was a
true attack. Use this as the "ML detection" half of the Blue Team demo.
"""
from __future__ import annotations

import argparse

import joblib

from features import CATEGORICAL, NUMERIC, build_dataset


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="model.joblib")
    ap.add_argument("--logs", required=True)
    ap.add_argument("--top", type=int, default=20)
    args = ap.parse_args()

    pipe = joblib.load(args.model)
    df = build_dataset(args.logs)
    if df.empty:
        raise SystemExit("no http_request rows found")

    X = df[NUMERIC + CATEGORICAL]
    pred = pipe.predict(X)
    scores = -pipe.named_steps["iso"].score_samples(pipe.named_steps["pre"].transform(X))
    df = df.assign(anomaly=(pred == -1), score=scores).sort_values("score", ascending=False)

    flagged = df[df["anomaly"]]
    print(f"scored {len(df)} requests — flagged {len(flagged)} as anomalous\n")
    print(f"{'score':>6}  {'method':<6} {'path_class':<28} {'status':>6}  label")
    for _, row in df.head(args.top).iterrows():
        mark = "ATTACK" if row["label"] == 1 else "normal"
        flag = "<== anomaly" if row["anomaly"] else ""
        print(f"{row['score']:6.3f}  {row['method']:<6} {row['path_class']:<28} "
              f"{int(row['status']):>6}  {mark:<6} {flag}")


if __name__ == "__main__":
    main()
