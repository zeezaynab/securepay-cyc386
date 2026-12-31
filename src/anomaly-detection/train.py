#!/usr/bin/env python3
"""Train an Isolation Forest anomaly detector on SecurePay request logs.

scikit-learn IsolationForest is UNSUPERVISED: it learns what "normal" traffic looks
like and flags outliers. We use the correlated security events only to *evaluate* the
model (precision/recall/F1/ROC-AUC), never to train it.

    python train.py --logs data/requests.jsonl --out model.joblib --report metrics.json

Outputs the fitted pipeline (joblib) and a metrics report (JSON + console table).
"""
from __future__ import annotations

import argparse
import json

import joblib
import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (confusion_matrix, precision_recall_fscore_support,
                             roc_auc_score)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from features import CATEGORICAL, NUMERIC, build_dataset


def make_pipeline(contamination: float) -> Pipeline:
    pre = ColumnTransformer([
        ("num", StandardScaler(), NUMERIC),
        ("cat", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL),
    ])
    iso = IsolationForest(
        n_estimators=200, contamination=contamination,
        max_samples="auto", random_state=42, n_jobs=-1,
    )
    return Pipeline([("pre", pre), ("iso", iso)])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--logs", required=True, help="JSONL log file (transfer-service stdout)")
    ap.add_argument("--out", default="model.joblib")
    ap.add_argument("--report", default="metrics.json")
    ap.add_argument("--contamination", type=float, default=None,
                    help="expected anomaly fraction; default = observed label rate")
    args = ap.parse_args()

    df = build_dataset(args.logs)
    if df.empty:
        raise SystemExit("no http_request rows found — is the log file correct?")
    y = df["label"].to_numpy()
    X = df[NUMERIC + CATEGORICAL]

    contamination = args.contamination if args.contamination is not None else max(
        0.01, min(0.45, float(y.mean()) or 0.1))
    pipe = make_pipeline(contamination)
    pipe.fit(X)                      # unsupervised: labels NOT used here

    pred = pipe.predict(X)           # +1 normal, -1 anomaly
    y_pred = (pred == -1).astype(int)
    scores = -pipe.named_steps["iso"].score_samples(pipe.named_steps["pre"].transform(X))

    p, r, f1, _ = precision_recall_fscore_support(y, y_pred, average="binary", zero_division=0)
    try:
        auc = roc_auc_score(y, scores) if len(set(y)) > 1 else float("nan")
    except ValueError:
        auc = float("nan")
    tn, fp, fn, tp = confusion_matrix(y, y_pred, labels=[0, 1]).ravel()

    report = {
        "samples": int(len(df)), "normal": int((y == 0).sum()), "anomalous": int((y == 1).sum()),
        "contamination": round(contamination, 3),
        "precision": round(float(p), 3), "recall": round(float(r), 3),
        "f1": round(float(f1), 3), "roc_auc": round(float(auc), 3) if auc == auc else None,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "features": NUMERIC + CATEGORICAL,
        "model": "sklearn IsolationForest (n_estimators=200)",
    }
    joblib.dump(pipe, args.out)
    with open(args.report, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"\nIsolationForest trained on {report['samples']} requests "
          f"({report['normal']} normal / {report['anomalous']} anomalous)")
    print(f"  precision {report['precision']}  recall {report['recall']}  "
          f"F1 {report['f1']}  ROC-AUC {report['roc_auc']}")
    print(f"  confusion: TP={tp} FP={fp} FN={fn} TN={tn}")
    print(f"  model -> {args.out}   report -> {args.report}")


if __name__ == "__main__":
    main()
