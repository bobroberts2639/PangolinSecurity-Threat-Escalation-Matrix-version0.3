# Pre-registered thresholds — Project Tiresias Phase 1

> **STATUS: ADOPTED as the Phase 1 pre-registration on 2026-08-15.**
>
> These values were derived from the Phase 1 methodology rather than copied from
> `phase1-solo-runbook.md`, which was not available. They are adopted deliberately
> and **before any result exists on real data** — which is the property that makes
> pre-registration mean anything. The provenance of the numbers matters less than
> the fact that they were fixed in advance.
>
> If the runbook resurfaces and disagrees, that is a finding to record in
> `DECISIONS.md`, not a licence to change these after seeing results.

`tiresias.ablation.Thresholds.load` reads the values below, so the code cannot
quietly disagree with the document.

## Machine-read values

- behavioural_max_relative_drop: 0.20
- collapse_min_skill: 0.10
- min_families_generalising: 0.5
- family_recall_floor: 0.20
- baseline_margin: 0.0

## What each one means

**behavioural_max_relative_drop (0.20)** — the relative PR-AUC drop under the
destination-IP ablation below which the signal counts as behavioural rather than
infrastructural. Measured on the retrieval (MNEMOSYNE) arm.

**collapse_min_skill (0.10)** — the ablated arm must achieve at least 10% of the
improvement *available* over the trivial baseline:

```
skill = (PR-AUC − trivial) / (1 − trivial)
```

Below that, performance has collapsed. This is the KILL condition and it is
sufficient on its own.

*Why a skill score and not an absolute margin.* An earlier draft used "ablated
PR-AUC must exceed trivial by 0.05". That is silently scale-dependent: on a test
fold with 1% positives, trivial PR-AUC is ~0.01 and the bar is one almost
anything clears; at 60% positives the same number is demanding. Since real CTU-13
folds will be heavily imbalanced and the synthetic fixtures are not, an absolute
margin would have meant two different things in two places. A raw lift *ratio*
(e.g. 3× trivial) fails at the opposite end — above 33% positives it exceeds 1.0
and nothing can pass. The skill score is well-behaved across the whole range.

**min_families_generalising (0.5)** — the fraction of held-out families on which
the ablated arm must clear `family_recall_floor`. Results holding on a minority
of families is overfitting to a family, not generalisation across them. Note that
*exactly* 50% fails, which matters if you hold out an even number.

**family_recall_floor (0.20)** — recall at 1% FPR below which a held-out family
counts as a failure. This is a "detected this family at all" bar, not a "works
well" bar.

**baseline_margin (0.0)** — how far the ablated arm must exceed each baseline's
PR-AUC. Zero means it must simply beat them.

## Decision table

Evaluated in order; the first match wins.

| # | Condition | Verdict |
|---|---|---|
| 1 | Ablated skill ≤ 0.10 | **KILL** (sufficient alone) |
| 2 | No baselines supplied | **INCONCLUSIVE** — two GO criteria unverifiable |
| 3 | Ablated PR-AUC ≤ JA4+ or ≤ best time-lagged IOC | **KILL** |
| 4 | Ablated arm generalises on ≤50% of held-out families | **KILL** |
| 5 | Relative drop ≤20% | **GO** — whether or not the CI contains zero |
| 6 | Relative drop >20% **and** CI contains zero | **INCONCLUSIVE** |
| 7 | Relative drop >20% **and** CI excludes zero | **CONTINUE-WITH-CONSTRAINTS** |

**Rows 2 and 3 are the baseline gate.** A detector that loses to a free JA4+
fingerprint matcher, or to a threat-intel feed applied as it arrived, is not a
result no matter how well it survives the ablation. Without `baselines.json` the
runner cannot check either, so GO is unavailable — it will not quietly issue a
verdict on half the criteria.

The strongest IOC lag configuration is the comparator. Beating only the weakest
setting of a baseline is not beating the baseline.

**On the confidence interval.** It is read *conditionally on the direction of the
point estimate*, which is the part that is easy to get backwards. A CI containing
zero means "no detectable difference between the arms" and nothing more. If the
point estimate is already inside the behavioural bound, that is the **strongest**
form of GO — the ablation cost nothing measurable. It is only when the point
estimate suggests a large drop that a zero-straddling CI is a problem, because
then the harness cannot separate real degradation from noise. That is a
sample-size finding: add held-out families or flows and re-run.

## Standing rule

These do not move after results are seen. If you want to adjust one, write the
wanted change and the reason in `DECISIONS.md` first — and then don't.

The **ablated** number is the real number. The with-IP number is an upper bound
of no scientific interest.
