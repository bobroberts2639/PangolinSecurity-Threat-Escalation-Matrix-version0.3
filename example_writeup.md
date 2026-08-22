# Project Tiresias — Phase 1 Week 1 result

**Date:** 2026-08-15 · **Verdict:** **GO** · **Seed:** 20260808
**Components:** ARGUS (detector), MNEMOSYNE (reference store)

> Generated from `ablation_result.json`. Numbers are transcribed by machine; the interpretation sections are yours to fill in.

## The one number

The **ablated** result is the real result. The with-identity number is an upper bound of no scientific interest.

| | PR-AUC | vs trivial |
|---|---|---|
| Ablated (behaviour only) | **0.8701** | +0.4951 |
| Full (with dst identity) | 0.8493 | +0.4743 |
| Trivial (random ranking) | 0.3750 | — |

Skill score (share of available lift over trivial): **0.7921** against a floor of 0.1.

Paired delta: **+0.0208** (+2.4%), 95% CI [+0.0057, +0.0335], 300 resamples.

## Why that verdict

- Ablated PR-AUC 0.8701 beats every baseline (JA4+ 0.3750, time-lagged IOC (lag=0d) 0.5417).
- Ablated arm generalises on 4/4 held-out families (recall >= 0.20).
- Relative PR-AUC drop under ablation is -2.4%, a statistically detectable but small degradation, within the pre-registered 20% bound.
- The signal is behavioural, not infrastructural. This is the finding the entire programme rests on -- put this plot in every future deck.

Thresholds source: `THRESHOLDS.md`

### Baseline gate

- JA4+: PR-AUC 0.3750 — beaten
- time-lagged IOC (lag=0d): PR-AUC 0.5417 — beaten

## Per-family generalisation (ablated, @1% FPR)

Per-family matters more than the aggregate: four families caught well and one missed entirely is a different result from mediocrity everywhere, and the aggregate hides the difference.

| Family | Recall | Clears floor |
|---|---|---|
| family-07 | 0.4533 | yes |
| family-04 | 0.4400 | yes |
| family-06 | 0.4067 | yes |
| family-02 | 0.3933 | yes |

## Baselines it had to beat

**JA4+ matching:** PR-AUC 0.3750 (the thing a competent defender already has for free).

| Lag (days) | Coverage | Naive (cheating) | Median lead | PR-AUC |
|---|---|---|---|---|
| 0 | 26.7% | 49.7% | 18.7d | 0.5417 |
| 3 | 25.3% | 49.7% | 18.7d | 0.5333 |

The gap between coverage and 'naive' is how much an IOC baseline flatters itself by matching against feeds that did not exist yet.

## Corpus and split

- Train: 3600 flows (600 malicious), 4 families
- Test: 1600 flows (600 malicious), 4 families
- Held out: family-02, family-04, family-06, family-07
- Benign strategy: stratified
- Split hash: `f29c8af21b2265b1` (seed 20260808)

- Feature dimensions: full 1558, ablated 598
- Backends: knn=numpy brute force (SLOW -- pip install faiss-cpu), supervised=numpy logistic (WEAK -- pip install xgboost)
- Runtime: 69.7s

### Shared-infrastructure leak check

| Key | Shared values | Jaccard | Test flows affected |
|---|---|---|---|
| dst_ip | 0 | 0.0000 | 0.00% |
| dst_ip_24 | 0 | 0.0000 | 0.00% |
| sni | 2 | 0.0023 | 0.33% |
| ja4s | 12 | 0.0140 | 3.17% |

---

## Interpretation — write this yourself

**What surprised me:**

_(the number you did not expect, and what you think caused it)_

**What I would do differently:**

_(the judgment call you are least comfortable with — also log it in DECISIONS.md)_

**What would change my mind:**

_(name the specific result that would flip this verdict. If you cannot name one, the experiment was not decisive and the next run needs redesigning, not rerunning.)_

**Honest caveats to state before anyone else does:**

- _(add yours)_

## Next step

Proceed to the §3e hand-built evolution probe. Put the ablation plot in every future deck — it is the evidence the programme rests on.
