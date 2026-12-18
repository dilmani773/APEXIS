# APEXIS Model Card

## What it is

APEXIS flags unusual API traffic. It scores each request with two unsupervised models, an Isolation Forest and a PyTorch autoencoder, and blends the scores into one number between 0 and 1. A language model then explains each alert. The language model does not affect detection.

## Training data

All training data is synthetic, made by the Forge generator in `forge/`.

| Item | Value |
|---|---|
| Records | 501,071 (Jan to Dec 2024) |
| Normal / attack | 460,000 / 41,071 (8.2%) |
| Users / IPs | 12,912 / 19,504 |
| Raw columns | 16 |
| Features used | 62 |

Attack types: credential stuffing (11,662), bot scraping (8,974), rate limit abuse (7,372), token abuse (5,690), endpoint scanning (4,170), data exfiltration (3,203).

## Features

| Group | Count | Examples |
|---|---|---|
| Request | 23 | status class, method risk, endpoint sensitivity, payload size, bot user agent |
| IP windows | 18 | request count and 401/403/404/429 rates over 60s, 300s and 3600s |
| User windows | 14 | request count, error rates and distinct IPs over 300s and 3600s |
| Time | 7 | hour, weekday, night flag, sin/cos of the hour |

Rolling windows only look backward, so no feature sees the future.

## Models

- **Isolation Forest:** 200 trees, contamination 0.08, RobustScaler.
- **Autoencoder:** 62-64-32-16-32-64-62, BatchNorm, dropout 0.1, MSE loss, Adam, 30 epochs. Trained on normal rows only.
- **Ensemble:** 0.10 x Isolation Forest + 0.90 x autoencoder. The weights come from 4-fold expanding-window temporal cross validation on the training period (mean CV F1 0.871).
- **Score scaling:** the Isolation Forest score is rescaled to 0-1 with bounds learned during training. The autoencoder's reconstruction error is log-transformed, z-scored against its training mean and standard deviation, and passed through a sigmoid. All of these bounds come only from training data and are saved with the model.

An earlier version rescaled the autoencoder's error with a hard clip to the training 1st/99th percentile. On data whose error scale differs a lot from training, that clip ties almost every row to the same value and destroys ranking. The sigmoid never hard-ties scores, so ranking survives even on a different scale. See "Real traffic test" below for why this mattered.

## Results on the held-out synthetic test set

The test set is the last 20% of the year (100,215 rows). It was used once.

| Model | ROC-AUC | Avg precision | Best F1 |
|---|---|---|---|
| Rule-based baseline | - | - | 0.516 |
| Isolation Forest | 0.9939 | 0.9435 | 0.8796 |
| Autoencoder | 0.9931 | 0.9060 | 0.8351 |
| Ensemble | 0.9953 | 0.9522 | 0.8876 |

Ensemble at the F1-best threshold (0.932): precision 0.95, recall 0.83.

Mean ensemble score by attack type: data exfiltration 0.979, rate limit abuse 0.963, credential stuffing 0.956, endpoint scanning 0.934, token abuse 0.848. Token abuse is the weakest.

Best F1 is taken at the threshold that maximises F1 on the evaluated data, so it is slightly optimistic. ROC-AUC and average precision do not depend on a threshold.

Source files: `brain/saved_models/eval_results_recalibrated.json`.

## Real traffic test

I ran the models on a live test: a FastAPI app, normal traffic from Locust, and real attack tools (ffuf and Python scripts). This took three rounds, because the first two rounds found testbed bugs, not model bugs.

**Round 1** (10,541 requests, 4.3% attacks): ROC-AUC 0.212, worse than chance. Diagnosis: 91% of normal traffic came from one IP address (Locust's default), so the IP-based features read normal traffic as a flood and attacks, spread across a few IPs, looked quiet by comparison.

**Round 2** (fix: each simulated visitor got its own IP; 13,554 requests, 6.2% attacks): Isolation Forest and ensemble ROC-AUC recovered to about 0.55-0.56, still weak. A second bug surfaced: unauthenticated calls (`/products`, `/health`) were all logged under one shared user ID, so the per-user "distinct IPs seen" feature exploded to the full visitor count for every normal request. The autoencoder's reconstruction error on real data was also far outside its training range, but its hard-clip score calibration tied almost every row to 1.0, hiding a strong raw-error signal (raw-error ROC-AUC 0.976, clipped-score ROC-AUC 0.546).

**Round 3** (fix: each unauthenticated visitor gets its own ID; autoencoder recalibrated with the sigmoid scheme above; 11,052 requests, 3.4% attacks):

| Model | ROC-AUC | Avg precision | Best F1 |
|---|---|---|---|
| Isolation Forest | 0.9976 | 0.9138 | 0.9186 |
| Autoencoder | 0.9762 | 0.9538 | 0.9684 |
| Ensemble | 0.9832 | 0.9577 | 0.9699 |

Ensemble at the F1-best threshold (0.912): precision 0.96, recall 0.98.

Both testbed bugs were data-collection artifacts of the live test harness, not of the models: the models were never retrained and never saw real data. Code for all three rounds, and the diagnostic scripts that found the two causes, are in `testbed/`.

## Limits

- Trained only on synthetic data; round 3 above is the only real-traffic validation.
- The real test is still a single run from one test harness, not independent traffic.
- Credential stuffing was not captured in round 3 (a scripting gap in that run), so its real-world detection rate is still untested; round 1/2 data suggest it is detected well once traffic is realistic.
- The test app is simple and is not production infrastructure.
- No adversarial testing.
- Rolling-window features need history, so very small batches score worse.
- No drift monitoring. Retrain when data changes.

## Intended use

Research, teaching and prototyping. It is not a certified security product. Do not block IPs or accounts using its scores alone.

See also: [README.md](../README.md) and [integration.md](../integration.md).
