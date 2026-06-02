# APEXIS Model Card

## Model Overview

| Property | Value |
|---|---|
| **Task** | Unsupervised anomaly detection on API gateway logs |
| **Models** | Isolation Forest + Autoencoder (PyTorch) + Ensemble |
| **Training data** | 501,071 synthetic API log records (2024-01-01 → 2024-12-30) |
| **Normal records** | 460,000 (91.8%) |
| **Attack records** | 41,071 (8.2%) |
| **Features** | 62 engineered features from 16 raw columns |
| **Training time** | ~3 minutes (CPU) |

---

## Dataset Statistics

| Metric | Value |
|---|---|
| Total records | 501,071 |
| Unique users | 12,912 |
| Unique IPs | 19,504 |
| Unique endpoints | 94,490 |
| Date range | Full year 2024 |

### Attack Type Breakdown

| Attack Type | Records | % of Attacks |
|---|---|---|
| Credential Stuffing | 11,662 | 28.4% |
| Bot Scraping | 8,974 | 21.8% |
| Rate Limit Abuse | 7,372 | 17.9% |
| Token Abuse | 5,690 | 13.8% |
| Endpoint Scanning | 4,170 | 10.1% |
| Data Exfiltration | 3,203 | 7.8% |

---

## Feature Engineering

62 features across 4 groups:

| Group | Features | Description |
|---|---|---|
| Request-level | 23 | Status codes, method risk, endpoint sensitivity, payload size, latency, user agent |
| IP rolling windows | 18 | 60s / 300s / 3600s aggregates per IP (request count, 401/403/404/429 rates, latency) |
| User rolling windows | 14 | 300s / 3600s aggregates per user (request count, error rate, unique IPs) |
| Temporal | 7 | Hour, day-of-week, is_weekend, is_night, circular sin/cos encoding |

---

## Model Performance

### Individual Models

| Model | ROC-AUC | Avg Precision | Best F1 | Threshold |
|---|---|---|---|---|
| Isolation Forest | 0.9813 | 0.8844 | 0.8026 | 0.406 |
| Autoencoder | 0.9941 | 0.9425 | 0.8707 | 0.040 |
| **Ensemble** | **0.9888** | **0.9302** | **0.8571** | **0.214** |

### Ensemble Classification Report

```
              precision    recall  f1-score   support

      normal       0.98      0.99      0.99    460000
      attack       0.90      0.82      0.86     41071

    accuracy                           0.98    501071
   macro avg       0.94      0.91      0.92    501071
weighted avg       0.98      0.98      0.98    501071
```

### Per Attack Type Detection (Ensemble Mean Score)

| Attack Type | Mean Score | Strength |
|---|---|---|
| Data Exfiltration | 0.8919 | ██████████████████████ Excellent |
| Rate Limit Abuse | 0.4146 | ██████████ Good |
| Credential Stuffing | 0.3983 | █████████ Good |
| Bot Scraping | 0.3552 | ████████ Moderate |
| Endpoint Scanning | 0.3319 | ████████ Moderate |
| Token Abuse | 0.1809 | ████ Weak |

---

## Model Architecture

### Isolation Forest
- `n_estimators`: 200 trees
- `contamination`: 0.08 (matches dataset attack ratio)
- Preprocessing: `RobustScaler` (outlier-resistant)
- Training: Unsupervised — no labels used

### Autoencoder
- Architecture: `62 → 64 → 32 → 16 → 32 → 64 → 62`
- Bottleneck: 16 dimensions
- Training: **Normal records only** (460,000 samples)
- Epochs: 30 | Batch size: 2048 | LR: 1e-3
- Loss: MSE reconstruction error
- Optimizer: Adam with weight decay + ReduceLROnPlateau

### Ensemble
- Weights: IF × 0.45 + AE × 0.55
- AE weighted higher — better at temporal behavioral patterns

---

## Threat Level Mapping

| Score Range | Threat Level | Action |
|---|---|---|
| 0.00 – 0.19 | NORMAL | No action |
| 0.20 – 0.39 | LOW | Log and monitor |
| 0.40 – 0.59 | MEDIUM | Investigate |
| 0.60 – 0.79 | HIGH | Immediate investigation |
| 0.80 – 1.00 | CRITICAL | Block + escalate |

---

## Limitations

- **Token abuse detection is weakest** (mean score 0.18) — legitimate user ID + valid token looks normal except for geo anomaly
- **Synthetic training data** — real production logs may have different distributions
- **No concept drift handling** — model should be retrained periodically on new data
- **Single-request scoring** — rolling window features require a batch of records for best performance

---

## Intended Use

APEXIS is designed for:
- Security research and education
- API gateway threat intelligence prototyping
- Demonstrating ensemble anomaly detection on network logs

It is **not** a production-certified security product and should not be the sole basis for blocking or legal action.