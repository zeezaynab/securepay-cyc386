# IsolationForest — evaluation results

Trained on request logs captured on this machine (29 Dec 2026): a paced **normal baseline**
(`generate_traffic.py`) plus the **Red Team attacks** (`../red-team/attack.py`), captured from
the `transfer-service` stdout. Numbers are reproducible via the steps in `README.md`; raw
figures in `metrics.json`.

## Dataset
- **234 requests** — 188 normal, 46 anomalous (label = produced a hostile security event, or 4xx/5xx).
- Contamination (expected anomaly fraction) set to the observed rate ≈ **0.20**.

## Results

| Metric | Value |
|---|---|
| **ROC-AUC** | **0.881** |
| Precision | 0.565 |
| Recall | 0.565 |
| F1 | 0.565 |
| Confusion | TP 26 · FP 20 · FN 20 · TN 168 |

## Interpretation (honest)

- **ROC-AUC 0.881 is the headline:** the model *ranks* attack requests well above normal ones.
  The anomaly **score** is the useful output (feed it to the SIEM as a risk score), more than the
  hard +1/-1 label at the default threshold.
- **Precision/recall ≈ 0.57 at the default threshold** is modest and expected for *unsupervised*
  detection on a small, mostly-benign sample:
  - Some attacks are intrinsically request-shaped like normal traffic (a BOLA read is a `GET …/:id`
    that returns `404` — indistinguishable from a legit not-found at the feature level). These are
    better caught by the **deterministic rules** in `../../docs/attack-mapping.md` (`bola_attempt`
    event), which is exactly why the ML model is a **complement**, not a replacement.
  - A few rare-but-benign endpoints (`/readyz`, `/auth/logout`) are flagged as outliers simply
    because they are infrequent — classic unsupervised false positives.
- **Tuning:** raise the decision threshold (lower contamination) to trade recall for precision, or
  add features (per-IP/user request rate, inter-arrival time, path entropy, rolling error ratio)
  to separate scan/automation bursts — the single biggest win on a larger capture.

## Role in the defence

Deterministic SIEM rules (P4) catch the **known** attack signatures with high precision; this
IsolationForest adds **coverage for the unknown** — unusual request shapes no rule anticipated —
and produces a continuous risk score per request. Use `detect.py` to score any log file.
