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
- **Score scaling:** each score is rescaled to 0-1 with bounds learned during training and saved with the model. Earlier versions rescaled each batch on its own, which hid problems on new data.

## Results on the held-out synthetic test set

The test set is the last 20% of the year (100,215 rows). It was used once.

| Model | ROC-AUC | Avg precision | Best F1 |
|---|---|---|---|
| Rule-based baseline | - | - | 0.516 |
| Isolation Forest | 0.9939 | 0.9435 | 0.8796 |
| Autoencoder | 0.9895 | 0.7891 | 0.8283 |
| Ensemble | 0.9948 | 0.9470 | 0.8898 |

Ensemble at the F1-best threshold (0.937): precision 0.95, recall 0.83.

Mean ensemble score by attack type: data exfiltration 0.979, credential stuffing 0.954, rate limit abuse 0.954, endpoint scanning 0.905, token abuse 0.707. Token abuse is the weakest.

Best F1 is taken at the threshold that maximises F1 on the evaluated data, so it is slightly optimistic. ROC-AUC and average precision do not depend on a threshold.

Source files: `brain/saved_models/eval_results_recalibrated.json`.

## Real traffic test

I also ran the models on a small live test: a FastAPI app, normal traffic from Locust, and real attack tools (ffuf and Python scripts). It gave 10,541 requests, of which 458 (4.3%) were attacks.

| Setting | ROC-AUC |
|---|---|
| Per-batch score scaling (old) | 0.657 |
| Fixed score scaling (current) | 0.212 |

Performance dropped a lot. With fixed scaling, real scores fall outside the range seen in training, so almost every request gets a score near the top. Per-attack mean scores stayed above 0.94, so the scores point the right way but no longer separate attacks from normal traffic. This is a gap between synthetic and real data. Code is in `testbed/`.

## Limits

- Trained only on synthetic data. Do not expect these scores on real traffic.
- The real test is small (as few as 4 rows for one attack type), from one run, with no confidence intervals.
- The test app is simple and is not production infrastructure.
- No adversarial testing.
- Rolling-window features need history, so very small batches score worse.
- No drift monitoring. Retrain when data changes.

## Intended use

Research, teaching and prototyping. It is not a certified security product. Do not block IPs or accounts using its scores alone.

See also: [README.md](../README.md) and [integration.md](../integration.md).
