# SecurePay — ML anomaly detection (Person 2)

Unsupervised anomaly detection on the SecurePay request logs using
**scikit-learn `IsolationForest`**, as required for the Security Analyst deliverable.
It flags abnormal API traffic (the Red Team attacks, scans, auth failures) from the
normal workload, using only request-intrinsic features — the security-event stream is
used **only to label for evaluation**, never to train.

## Files

| File | Purpose |
|---|---|
| `features.py` | Parse the JSON log stream → one feature row per `http_request` + a ground-truth label. |
| `generate_traffic.py` | Produce a realistic **normal** workload (baseline for the model to learn). |
| `train.py` | Fit the IsolationForest pipeline, save `model.joblib`, write `metrics.json`. |
| `detect.py` | Score a log file, list the most anomalous requests. |
| `data/requests.jsonl` | Captured transfer-service logs used for the shipped model (redacted — secrets never logged). |
| `metrics.json` / `metrics.md` | Evaluation results for the shipped model. |

## Features (per request)

`method`, `path_class` (ids collapsed to `:id`), `status`, `latency_ms`, `bytes_in`,
`ua_len`, `authenticated` — see `docs/logging-format.md` for the field contract.
Categorical features are one-hot encoded; numeric features standardised.

## Reproduce

```bash
cd src/anomaly-detection
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 1. normal baseline, then attacks (the stack must be up)
python generate_traffic.py --n 150
python ../red-team/attack.py                        # produces the anomalies

# 2. capture logs and train
docker compose logs --no-log-prefix --no-color transfer-service > data/requests.jsonl
python train.py --logs data/requests.jsonl --out model.joblib --report metrics.json

# 3. detect / demo
python detect.py --model model.joblib --logs data/requests.jsonl --top 25
```

## How it fits the project

- **Labels / features** come from `docs/logging-format.md` (the P1 contract) and the
  detection events in `docs/attack-mapping.md`.
- **Anomalies** are the behaviours produced by `src/red-team/attack.py`.
- The model is a **complement** to the deterministic SIEM rules P4 builds: rules catch the
  known signatures; the IsolationForest flags unusual request shapes that no rule anticipated.
- Results and interpretation: `metrics.md` and `docs/pentest/pentest-report.md`.
