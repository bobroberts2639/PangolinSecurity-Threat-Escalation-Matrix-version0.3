# Project Tiresias — Phase 1 Week 1 result

**Date:** 2026-08-20 · **Verdict:** **INCONCLUSIVE** · **Seed:** 20260808
**Components:** ARGUS (detector), MNEMOSYNE (reference store)

> Generated from `ablation_result.json`. Numbers are transcribed by machine; the interpretation sections are yours to fill in.

## The one number

The **ablated** result is the real result. The with-identity number is an upper bound of no scientific interest.

| | PR-AUC | vs trivial |
|---|---|---|
| Ablated (behaviour only) | **0.8698** | +0.3698 |
| Full (with dst identity) | 0.8892 | +0.3892 |
| Trivial (random ranking) | 0.5000 | — |

Skill score (share of available lift over trivial): **0.7396** against a floor of 0.1.

Paired delta: **-0.0195** (-2.2%), 95% CI [-0.0221, -0.0172], 400 resamples.

## Why that verdict

- No baselines supplied, so two of the four GO criteria -- beating JA4+ and beating time-lagged IOC matching -- could not be checked. A detector that loses to a free fingerprint matcher is not a result, so GO is not available without them.
- Run `baselines --out-dir <dir>` and pass `--baselines <dir>/baselines.json`.

Thresholds source: `THRESHOLDS.md`

### Baseline gate

**No baselines were supplied**, so 'beats JA4+' and 'beats time-lagged IOC' could not be checked. GO is unavailable on a half-checked criteria set.

## Per-family generalisation (ablated, @1% FPR)

Per-family matters more than the aggregate: four families caught well and one missed entirely is a different result from mediocrity everywhere, and the aggregate hides the difference.

| Family | Recall | Clears floor |
|---|---|---|
| menti | 0.9959 | yes |
| neris | 0.4508 | yes |
| virut | 0.2051 | yes |

## Baselines it had to beat

_No `baselines.json` supplied — rerun `baselines --out-dir` and regenerate. A result without its baselines is not interpretable._

## Corpus and split

- Train: 45969 flows (19772 malicious), 3 families
- Test: 30791 flows (20439 malicious), 3 families
- Held out: menti, neris, virut
- Benign strategy: stratified
- Split hash: `f0be94a79f02e4c7` (seed 20260808)

- Feature dimensions: full 406, ablated 166
- Backends: knn=numpy brute force (SLOW -- pip install faiss-cpu), supervised=numpy logistic (WEAK -- pip install xgboost)
- Runtime: 40.6s

### Shared-infrastructure leak check

| Key | Shared values | Jaccard | Test flows affected |
|---|---|---|---|
| dst_ip | 204 | 0.0216 | 32.50% |
| dst_ip_24 | 178 | 0.0231 | 36.01% |

> Held-out families share `dst_ip_24` with training families on 36.0% of test flows. A strong un-ablated number may be partly memorisation — which is exactly what the ablation is there to strip out.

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

Do not proceed on this result. Add held-out families or flows and re-run — the ablation has not been measured precisely enough to interpret in either direction.
