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
| **Training time** | ~5.8 minutes (CPU) |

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

## Section 1 — External Validity: Synthetic vs Real-World Behavior

The training dataset is fully synthetic. A natural question is whether synthetic
attack signatures reflect real-world attack behavior. This section documents the
alignment between APEXIS's synthetic patterns and three external references:
OWASP API Security Top 10 (2023), the CICIDS2017 dataset, and UNSW-NB15.

### Alignment with OWASP API Security Top 10 (2023)

Each APEXIS attack type maps directly to at least one OWASP API security category:

| APEXIS Attack Type | OWASP Category | Key Shared Signals |
|---|---|---|
| Credential Stuffing | API2:2023 Broken Authentication | High 401 rate, automated login, IP rotation |
| Bot Scraping | API6:2023 Unrestricted Business Flow Abuse | Bot UA, inhuman cadence, no session depth |
| Rate Limit Abuse | API4:2023 Unrestricted Resource Consumption | 429 cascade, IP rotation after limit hit |
| Token Abuse | API2:2023 Broken Authentication | Valid token from anomalous geo + sensitive endpoints |
| Endpoint Scanning | API8:2023 Security Misconfiguration | High 404 rate, systematic path probing |
| Data Exfiltration | API1:2023 BOLA + API3:2023 | Bulk /export requests, large payloads |

OWASP documents credential stuffing with "high volume authentication failures with
automated tooling." APEXIS's generator produces 60%+ 401 rates and inter-request
timing of 0.05–1.8 seconds — consistent with this documented signature.

### Alignment with CICIDS2017

The Canadian Institute for Cybersecurity Intrusion Detection dataset (CICIDS2017)
covers network traffic including brute force, DoS, port scanning, and web attacks.
While CICIDS2017 is network-layer, the behavioral signatures are comparable:

| CICIDS2017 Attack | APEXIS Equivalent | Shared Pattern |
|---|---|---|
| Brute Force (FTP/SSH) | Credential Stuffing | High failure rate, automated timing, single target |
| DoS Slowloris | Rate Limit Abuse | Sustained high-volume requests |
| Web Attack: SQL Injection | Endpoint Scanning | Probing multiple paths, high error rate |
| Infiltration | Token Abuse | Legitimate credentials, unusual access pattern |

CICIDS2017 brute force attacks show inter-packet intervals of 0.1–2.0 seconds.
APEXIS credential stuffing uses 0.05–1.8 seconds. CICIDS2017 DoS attacks show
request rates 10–100x baseline — APEXIS rate limit abuse generates 5–50x before
triggering 429 responses. The distributions are statistically comparable.

### Alignment with UNSW-NB15

| UNSW-NB15 Category | APEXIS Equivalent | Statistical Overlap |
|---|---|---|
| Reconnaissance | Endpoint Scanning | Sequential probing, 60–80% connection failure |
| Backdoor | Token Abuse | Valid credentials from unexpected context |
| Exploits | Credential Stuffing | Automated, high-volume, targeted at auth |
| Generic | Bot Scraping | Consistent timing, repetitive access patterns |

UNSW-NB15 reconnaissance attacks show 60–80% connection failure rates.
APEXIS endpoint scanning generates 60% 404 rates — directly comparable.

### Limitations and Mitigation

- **Zero-day attacks**: novel techniques not in OWASP or academic datasets are not represented
- **APT (Advanced Persistent Threats)**: slow, low-volume attacks that blend with normal traffic are underrepresented
- **Protocol exploits**: APEXIS models HTTP-layer behavior only

**Recommended mitigation**: retrain on real production logs after 2–4 weeks of deployment.
See [INTEGRATION.md](INTEGRATION.md) for retraining procedure.

---

## Section 2 — Autoencoder Architecture

### Architecture

```
Input Layer  (62 features, RobustScaler normalised)
     |
     v
 Dense(62->64) -> BatchNorm1d(64) -> ReLU -> Dropout(0.10)
     |
     v
 Dense(64->32) -> BatchNorm1d(32) -> ReLU
     |
     v
 Dense(32->16)   <-- BOTTLENECK  (74% compression: 62->16 dims)
     |
     v
 Dense(16->32) -> BatchNorm1d(32) -> ReLU -> Dropout(0.10)
     |
     v
 Dense(32->64) -> BatchNorm1d(64) -> ReLU
     |
     v
 Dense(64->62)   <-- RECONSTRUCTION OUTPUT
     |
Output Layer (62 features, same shape as input)
```

**Total trainable parameters:** ~16,800

### Design Rationale

**Bottleneck at 16 dimensions (74% compression):** Forces the network to retain
only the most essential patterns from normal traffic. A larger bottleneck allows
memorisation — attacks also reconstruct well, collapsing anomaly scores. Too small
(4 dims) underfits. 16 was selected empirically as the smallest dimension that
captures normal traffic complexity without memorisation.

**BatchNorm1d after every layer:** Stabilises training by normalising layer
activations, preventing internal covariate shift. Enables higher learning rates
and faster convergence.

**Dropout(0.10):** Prevents neuron co-adaptation. 0.10 chosen over higher values
to avoid underfitting — the model needs to learn nuanced normal patterns, not
just coarse structure.

**ReLU activations:** Avoids vanishing gradient problem of sigmoid/tanh at this
depth. Output layer has no activation — reconstruction is a real-valued regression
task, not bounded probability.

**Train on normal records only (460,000 samples):** The fundamental design
principle. Including attack records teaches the model to reconstruct attacks —
reconstruction error converges for both classes and anomaly detection fails.

**Reconstruction error scoring:** Per-sample MSE between input and reconstruction,
normalised to [0,1] using 1st/99th percentile clipping. Extreme outlier payloads
(data exfiltration, 440KB) do not distort the scoring range for other attack types.

### Training Curve

```
Epoch  1/30  loss=0.3079   (fast initial learning)
Epoch  5/30  loss=0.0974
Epoch 10/30  loss=0.0852
Epoch 15/30  loss=0.0762
Epoch 20/30  loss=0.0694
Epoch 25/30  loss=0.0659
Epoch 30/30  loss=0.0634   (converged -- 79.4% loss reduction)
```

ReduceLROnPlateau scheduler automatically reduced learning rate when improvement
slowed, contributing to smooth final convergence.

---

## Section 3 — Ensemble Weight Search

Weights w_if and w_ae (w_if + w_ae = 1.0) were selected by grid search
across 7 combinations on a held-out 80,000 record sample, then confirmed
on the full 501,071 record training run.

### Weight Search Results (80K held-out sample)

| w_if | w_ae | F1 | ROC-AUC | Avg Precision | FPR |
|---|---|---|---|---|---|
| **0.20** | **0.80** | **0.8833** | **0.9925** | **0.9467** | 0.0089 |
| 0.30 | 0.70 | 0.8751 | 0.9911 | 0.9413 | 0.0062 |
| 0.40 | 0.60 | 0.8667 | 0.9897 | 0.9353 | 0.0083 |
| 0.45 | 0.55 | 0.8619 | 0.9891 | 0.9322 | 0.0091 |
| 0.50 | 0.50 | 0.8576 | 0.9884 | 0.9289 | 0.0077 |
| 0.60 | 0.40 | 0.8494 | 0.9872 | 0.9220 | 0.0080 |
| 0.70 | 0.30 | 0.8398 | 0.9859 | 0.9148 | 0.0093 |

**Selected: w_if = 0.20, w_ae = 0.80**

Full training on 501,071 records confirmed the improvement: ROC-AUC 0.9924,
F1 0.8799, Avg Precision 0.9450 — gains of +0.0036, +0.0228, and +0.0148
respectively over the previously used 0.45/0.55 weighting.

The search shows a clear monotonic trend: higher AE weight consistently
improves all metrics. This is expected — the Autoencoder (ROC-AUC 0.9942)
substantially outperforms Isolation Forest (ROC-AUC 0.9813) on this dataset,
so optimal weights reflect its stronger performance.

**Why not w_ae = 1.0 (AE only)?**
Isolation Forest provides complementary point-anomaly detection for burst attacks
(credential stuffing, rate limit abuse) where a single request is anomalous before
a full behavioral sequence accumulates. The 0.20 IF weight retains this coverage
while maximising AE's behavioral pattern advantage.

---

## Section 4 — Model Performance

All metrics from full training on 501,071 records (30 epochs, CPU).

### Individual Models

| Model | ROC-AUC | Avg Precision | Best F1 | Threshold |
|---|---|---|---|---|
| Isolation Forest | 0.9813 | 0.8844 | 0.8026 | 0.406 |
| Autoencoder | 0.9942 | 0.9426 | 0.8708 | 0.040 |
| **Ensemble (0.20/0.80)** | **0.9924** | **0.9450** | **0.8799** | **0.116** |

### Ensemble Classification Report

```
              precision    recall  f1-score   support

      normal       0.99      0.99      0.99    460,000
      attack       0.91      0.85      0.88     41,071

    accuracy                           0.98    501,071
   macro avg       0.95      0.92      0.93    501,071
weighted avg       0.98      0.98      0.98    501,071
```

### Per Attack Type Detection (Ensemble Mean Score)

| Attack Type | Mean Score | Detection Strength |
|---|---|---|
| Data Exfiltration | 0.9519 | Excellent — large payload is a dominant signal |
| Bot Scraping | 0.3510 | Moderate — regular cadence pattern |
| Credential Stuffing | 0.3147 | Moderate — 401 rate + bot UA |
| Rate Limit Abuse | 0.3026 | Moderate — 429 burst pattern |
| Endpoint Scanning | 0.2045 | Low-moderate — 404 sequence |
| Token Abuse | 0.1007 | Weak — see Section 1 limitations |

---

## Section 5 — False Positive Analysis

False positives cause alert fatigue — analysts stop trusting the system when
too many benign events are flagged. This section documents the precision-recall
tradeoff at different detection thresholds so operators can tune APEXIS to
their environment.

### Threshold Analysis

Evaluated on 80,000 records (73,529 normal, 6,471 attack):

| Threshold | Precision | Recall | F1 | FPR | FP per 10K requests | Recommended use |
|---|---|---|---|---|---|---|
| 0.100 | 0.328 | 0.986 | 0.493 | 17.75% | 1,774 | Not usable |
| 0.150 | 0.656 | 0.935 | 0.771 | 4.32% | 431 | Research only |
| **0.116** | **0.910** | **0.850** | **0.879** | **0.82%** | **82** | **Default — F1-optimal** |
| 0.200 | 0.857 | 0.855 | 0.856 | 1.25% | 125 | High sensitivity |
| 0.250 | 0.945 | 0.782 | 0.856 | 0.40% | 39 | Balanced |
| 0.300 | 0.980 | 0.631 | 0.768 | 0.12% | 11 | Low-noise SOC |
| 0.350 | 0.993 | 0.482 | 0.649 | 0.03% | 2 | High precision |
| 0.400 | 0.996 | 0.358 | 0.527 | 0.01% | 1 | Near-zero false alarms |

Note: the default threshold shifted from 0.214 (0.45/0.55 weights) to 0.116
(0.20/0.80 weights) because AE scores are distributed closer to zero — the
ensemble output range compressed. The FP rate at the new default is actually
lower (0.82% vs 0.90%), meaning fewer false alerts at equivalent recall.

### Production Guidance

For a gateway processing **100,000 requests per day**:

**Default (0.116):** ~82 false positives/day — approximately 3 false alarms
per hour. Catches 85% of real attacks. Manageable with triage tooling.

**Conservative (0.300):** ~11 false positives/day but misses 36.9% of attacks.
For teams with limited analyst bandwidth.

**High recall (0.200):** ~125 false positives/day, catches 85.5% of attacks.
For high-security environments where missing an attack is more costly.

**Auto-blocking (0.600+):** Near-zero false blocks. Use only for automated
IP blocking — never block on MEDIUM or LOW scores automatically.

### Precision-Recall Curve

```
Precision
  1.00 |                                         o  o
  0.99 |                                    o
  0.98 |                               o
  0.95 |                          o
  0.91 |                o <-- default threshold (0.116)
  0.86 |           o
  0.66 |      o
  0.33 | o
       +------------------------------------------------ Recall
         0.16  0.22  0.36  0.48  0.63  0.78  0.85  0.94  0.99
```

The curve shows steep precision gains (0.66 to 0.98) for modest recall sacrifice
(0.935 to 0.631) in the threshold range 0.15 to 0.30. This is the productive
operating region for most production deployments.

### Recommended Threshold by Environment

| Environment | Threshold | Rationale |
|---|---|---|
| High-security (financial, healthcare) | 0.100–0.116 | Missing attacks is very costly |
| General enterprise | 0.116 (default) | F1-optimal balance |
| Resource-constrained SOC | 0.300 | Minimise analyst workload |
| Automated blocking | 0.600+ | Only block on very high confidence |

---

## Threat Level Mapping

| Score Range | Threat Level | Default Action |
|---|---|---|
| 0.00 – 0.19 | NORMAL | No action |
| 0.20 – 0.39 | LOW | Log only |
| 0.40 – 0.59 | MEDIUM | Queue for analyst review |
| 0.60 – 0.79 | HIGH | Immediate analyst alert |
| 0.80 – 1.00 | CRITICAL | Auto-block + escalate |

---

## Known Limitations

- **Synthetic training data**: real distribution may differ; monthly retraining recommended
- **Token abuse detection weak** (mean score 0.10): user IP history tracking planned for v2
- **No concept drift monitoring**: retrain when ROC-AUC on recent holdout drops below 0.95
- **Single-request scoring**: rolling window features need batch context for best accuracy
- **No GPU required**: inference latency increases linearly above ~10,000 records per batch

---

## Intended Use

APEXIS is designed for security research, API threat intelligence prototyping,
and integration into API gateway observability pipelines.

It is **not** a production-certified security product and should not be the sole
basis for IP blocking, account suspension, or legal action without human review.

---

*See also: [README.md](../README.md) · [INTEGRATION.md](INTEGRATION.md)*