# Threshold reconciliation — runbook §5 vs adopted THRESHOLDS.md

**Date:** 15 August 2026
**Source of truth:** `phase1-solo-runbook.md` §3, §5 (recovered from
`C:\Data\Pangolin\Projects\Tiresias`)
**Standing rule:** the runbook wins. No results exist on real data yet, so
changes now are legitimate.

---

## What the runbook confirms (no change needed)

- **PR-AUC, not ROC-AUC, under imbalance.** §5. Matches.
- **IP-ablation collapse ⇒ KILL.** §5 Kill row, §3f. Matches.
- **Run the ablation early, week 1, "not last".** §3f, §6. Matches.
- **Family-disjoint split.** §3b. Matches.
- **Fails to beat JA4+ on unseen families ⇒ KILL.** §5 Kill row.
  This is the baseline gate I added on my own initiative two sessions ago. It
  turns out to be *literally the runbook's kill criterion* — §3c calls JA4+ "the
  real competitor… If you can't beat this on unseen families, you have no
  company. Primary bar." Independent arrival at the same rule is the strongest
  confirmation available here.

## What the runbook overrides (changes required)

### 1. Report at **host-day**, not per-flow — §5, first line

The single biggest gap. Every metric in the harness is currently per-flow. The
runbook is explicit: *"Report at host-day, not per-flow."*

This is not cosmetic. Per-flow evaluation inflates n by orders of magnitude,
makes the false-positive rate incomparable to anything an operator experiences,
and lets a detector look good by catching many flows of one noisy host. The unit
of alerting is a host on a day.

**Change:** aggregate scores to `(src_ip, date)` before metrics. Requires a new
aggregation layer and re-derivation of every reported number.

### 2. Operating points are **1e-4 and 1e-5 per host-day** — §5

Currently 1e-3 and 1e-2 per flow. Both the value *and the unit* are wrong.
The runbook's points are far stricter.

**Change:** `DEFAULT_FPRS = (1e-4, 1e-5)`, computed post-aggregation.

### 3. Missing required metrics — §5

- **family-recall@5** — not implemented.
- **AUT** (area under time-decay curve, TESSERACT) — not implemented; belongs
  with the temporal split in Week 2.

### 4. Both splits are required, not one — §3b

*"Build the splits (run both)"* — family-disjoint **and** temporal (train on
first-seen before *T*, test after). Only family-disjoint exists.

### 5. Hold out **lineages**, not family labels — §3b

*"A held-out family sharing a builder/packer with a training family isn't
genuinely novel."* The splitter groups by family string. For CTU-13 the seven
families are distinct lineages so this is currently harmless, but the concept
needs to be in the code before MCFP families arrive.

### 6. Sequestration at download time — §2

*"Sequester a slice of every dataset at download time and do not touch it until
the final run"* (Arp et al. leakage discipline). **Not done, and the data is now
on disk.** Week 4 is a single sealed run against it.

**Change:** sequester immediately, by a fixed hash rule, before any modelling.
Recorded honestly: the sequestration happens after download rather than at it,
which is a minor deviation to log — nothing has been modelled yet, so no
information has leaked.

### 7. The gradient-boosted classifier is a **baseline**, not a footnote — §3c

Listed third: *"strong, boring, often wins."* The harness computes it but does
not gate on it. If a boosted tree on the same features beats the retrieval, that
is a finding the verdict should reflect.

### 8. My "GO" over-claims — §5

The runbook's **Go** requires four things: beats JA4+ on family-disjoint at
matched FPR, **and** ablation survives, **and** hand-built evolutions measurably
help (§3e, Week 2), **and** Track B separates OT attack/benign (Week 3).

The harness only tests the first two. A week-one "GO" is at most *Track A
provisional*. Calling it GO invites exactly the overclaim the whole programme is
built to avoid.

**Change:** rename the verdict to `TRACK-A-PASS`, and state in the report that
runbook GO additionally requires §3e and Track B.

## Where the harness is *stricter* than the runbook (keep, but log)

§3f says strip "destination IP/domain". The harness also strips `dst_port`,
JA4S, JA4TS, JA4X and cert fields. Tightening before results is always safe, and
the reasoning (a C2 endpoint is `ip:port`; server-side fingerprints identify the
server) stands. Logged as a deliberate deviation.

The runbook's KILL list does not include "generalises on ≤50% of held-out
families". Keeping it — it is a stricter reading of "beats JA4+ on unseen
families", and catches single-family overfitting the aggregate would hide.

---

## Revised threshold table (proposed)

| # | Condition | Verdict |
|---|---|---|
| 1 | Ablated skill ≤ 0.10 **at host-day** | KILL |
| 2 | No baselines supplied | INCONCLUSIVE |
| 3 | Ablated ≤ JA4+, ≤ strongest time-lagged IOC, or ≤ gradient-boosted baseline | KILL |
| 4 | Generalises on ≤50% of held-out families | KILL |
| 5 | Relative PR-AUC drop ≤ 20% | **TRACK-A-PASS** (not GO) |
| 6 | Drop > 20%, CI contains zero | INCONCLUSIVE |
| 7 | Drop > 20%, CI excludes zero | QUALIFIED |

Metrics reported at host-day: detection rate @ FPR 1e-4 and 1e-5, PR-AUC,
family-recall@5. AUT once the temporal split exists.

Runbook **GO** = TRACK-A-PASS + §3e evolutions help + Track B separates OT.
Runbook **Qualified** = beats baselines but §3e fails or Track B weak.


---

# Findings from the real data (15 August 2026)

Two things surfaced only by ingesting CTU-13 and counting. Both change decisions.

## A. The host-day key must include the capture

`src_ip|date` merged flows from *different scenarios* into one host-day. CTU-13
reuses the same internal addresses (147.32.x.x) across scenarios and several were
recorded on the same date, so **71 of 229 host-day keys spanned multiple
captures**. The visible symptom: Virut had 32,732 malicious flows but *zero*
malicious host-days — every one had been absorbed into an Rbot host-day, because
the family was resolved alphabetically from a key that contained both.

At host-day granularity this makes a family-disjoint split unenforceable: the
reporting unit itself would straddle the split. Key is now
`capture|src_ip|date`; all 7 families now have malicious host-days and 0 keys
span captures.

## B. Excluding background makes the runbook's metrics unmeasurable

This overturns an earlier decision of mine, and the reversal is forced by
arithmetic rather than opinion.

I argued — repeatedly — that CTU-13 background traffic should be excluded because
it is *unverified*, not confirmed-clean, and counting it as benign flatters the
false-positive rate. That reasoning is still correct about label quality. But
§5 requires reporting at **1e-4 and 1e-5 FPR per host-day**, and:

| | host-days |
|---|---|
| Working corpus, background excluded | **357** (50 malicious, 307 benign) |
| Finest FPR resolvable with 307 benign host-days | **3.3e-3** |
| Needed for 1e-4 | 10,000 |
| Needed for 1e-5 | 100,000 |
| Background traffic, 3 scenarios sampled | **732,796** |
| Background traffic, extrapolated to 13 | **~3.2 million** |

Excluding background leaves the corpus ~30× too coarse to measure even the
looser of the two required operating points. Including it puts both comfortably
in range.

**Resolution: background is included as the benign population, tagged
`unverified`.** The false-positive rate an operator experiences is alerts per
monitored host-day across *all* hosts — which is exactly what the background
population represents. The label-quality objection is handled by tagging rather
than exclusion, and it errs in the safe direction: if background contains
undetected malicious traffic that the detector flags, that is counted as a false
positive when it may be a true one, so the measured FPR is an **over**estimate.
Conservative is the right way to be wrong here.

Two consequences to carry forward:

**Per-family mass at host-day is thin.** Malicious host-days: rbot 22, neris 12,
nsis.ay 9, virut 3, murlo 2, menti 1, sogou 1. A held-out family with one
malicious host-day yields a recall of exactly 0 or 1 — not a measurement. Only
rbot, neris and nsis.ay have enough mass to hold out meaningfully, which is
fewer than the runbook's implied several. Flow-level has ample mass; host-day
does not. This constrains what the family-disjoint result can claim and should
be stated in the writeup rather than discovered by a reviewer.

**Background host-days are thin individually** — scenario 1 gives 542k host-days
from 2.75M flows, ~5 flows each, mostly transient external sources. Whatever
aggregation turns flow scores into a host-day score (max, mean, top-k mean) will
behave very differently on a 5-flow host than on a 500-flow one. Max-score
aggregation is standard for alerting but biases toward busy hosts. This needs an
explicit choice, recorded.

## Architectural consequence

With background included the corpus is ~20M flows, which will not fit in memory
as a flow table. Since the reporting unit is the host-day, ingest should
aggregate flows to host-day features during the streaming pass rather than
materialising every flow. That is the correct architecture regardless of memory,
and it is a rewrite of the ingest path rather than a tweak.


---

# C. Statistical power: CTU-13 cannot decide Phase 1 at host-day (15 Aug 2026)

Host-day aggregation is now built and run over all 13 scenarios. It fixes the
measurability problem in §B and immediately exposes a larger one.

## The corpus at the required reporting unit

| | host-days |
|---|---|
| Working | **1,979,694** (42 malicious, 1,979,652 benign) |
| Sealed (20%, untouched) | **465,296** (7 malicious) |
| Positive rate | 2.12e-05 |
| Benign provenance | 1,979,393 unverified / 259 verified |
| Finest resolvable FPR | 5.05e-07 |

The FPR side is now healthy: at 1e-4 the budget is 198 false-positive host-days,
at 1e-5 it is 19.8. Both operating points are measurable, which was the point of
including background.

## The problem: 42 malicious host-days

Malicious host-days by family (working / sealed):

| family | working | sealed |
|---|---|---|
| rbot | 18 | 4 |
| neris | 10 | 1 |
| nsis.ay | 8 | 1 |
| virut | 3 | 0 |
| menti | 1 | 0 |
| murlo | 1 | 1 |
| sogou | 1 | 0 |

This is not a preprocessing artefact. CTU-13 is thirteen scenarios, each with
roughly one infected host observed for roughly one day. At the unit the runbook
requires, the positive class is ~42 examples and no amount of modelling changes
that.

## What that does to the decision

95% Wilson intervals on held-out recall:

| hold-out | n | observed 0.50 | observed ~0.80 |
|---|---|---|---|
| nsis.ay + virut + menti + murlo + sogou | 14 | [0.27, 0.73] | [0.52, 0.92] |
| virut + menti + murlo + sogou | 6 | [0.19, 0.81] | [0.44, 0.97] |
| neris only | 10 | [0.24, 0.76] | [0.49, 0.94] |
| rbot only | 18 | [0.29, 0.71] | [0.55, 0.91] |

Interval widths of **0.36 to 0.62**. The Phase 1 question is "does ARGUS beat
JA4+ on unseen families" — a comparison, which needs more precision than a single
estimate, not less. At n=14, one method must win outright on more than half the
positives before the difference is distinguishable from chance.

**A go/kill decision taken on an interval that wide is not a decision.** It is a
coin flip wearing a confidence interval, and pre-registering thresholds against
it does not make it rigorous — it makes it rigorous-looking.

## Recommendation: split the question in two

**Runnable now, at flow level — the §3f IOC-matcher check.** 641k labelled flows,
355k malicious. The ablation asks whether performance *collapses* when
destination identity is stripped: a large effect, and there is ample power to
see it. This is the question the runbook says to answer first and "not last", and
it does not depend on the reporting unit. Report it as a mechanism check, not as
the go/kill result.

**Blocked until MCFP — the host-day family-disjoint decision.** Malicious
host-day mass is the binding constraint, and the fix is already in the plan:
§2 names "Stratosphere CTU-13 **/ Malware Capture Facility**" together. MCFP is
hundreds of captures, each contributing infected host-days. That is where the
positive class comes from; CTU-13 supplies the benign denominator.

Running the family-disjoint ablation on CTU-13 alone and reporting the number
would be the most expensive kind of mistake available here — an underpowered
result that looks like evidence.
