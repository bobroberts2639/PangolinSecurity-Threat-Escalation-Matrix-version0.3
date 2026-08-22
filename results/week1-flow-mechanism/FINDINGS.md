# Week 1 mechanism check — flow level, CTU-13

**Date:** 2026-08-20 · **Seed:** 20260808 · **Verdict returned:** INCONCLUSIVE

## What this is, and what it is not

This answers the runbook's §3f question — *"strip destination IP/domain entirely
and re-run; if performance collapses, you've built an IOC matcher with extra
latency"* — which §6 says to run in week one and "not last".

It is **not** the go/kill result. That requires the host-day reporting unit (§5)
and more malicious host-days than CTU-13 contains. See `RECONCILIATION.md` §C.

## The answer: no collapse

| | PR-AUC |
|---|---|
| Full (with destination identity) | 0.8892 |
| **Ablated (behaviour only)** | **0.8698** |
| Trivial (random ranking) | 0.5000 |

Relative drop **2.2%**, 95% CI [-0.0221, -0.0172]. Skill score **0.74** against a
floor of 0.10.

Stripping destination IP, /24, /16, SNI, host, cert fields **and** `dst_port`
costs about two points of PR-AUC. The pre-registered behavioural bound is 20%.
On this corpus, at this unit, **ARGUS is not an IOC matcher wearing an embedding
costume** — the failure mode the week-one experiment exists to catch is absent.

That is more meaningful than it first looks, because the split's own leak check
came back **SEVERE**: 36% of held-out malicious flows contact destination /24s
that training families also contacted. Infrastructure overlap was available to be
exploited, and removing it barely moved the result.

## Two findings that are not good news

**The supervised baseline beats the retrieval.** Ablated: supervised 0.9096 vs
k-NN retrieval 0.8698. The runbook predicted this — §3c calls the gradient-boosted
classifier "strong, boring, often wins". It means the value is currently in the
featurisation, not in MNEMOSYNE's retrieval architecture. And the supervised arm
here is the *numpy logistic fallback*, not XGBoost — a weaker model than intended
still beats retrieval, which sharpens the point rather than softening it.

**Per-family recall is wildly uneven** (ablated, @1% FPR):

| family | recall |
|---|---|
| menti | 0.996 |
| neris | 0.451 |
| virut | 0.205 |

The 0.87 aggregate hides that virut is barely detected and sits on the 0.20 floor.
This is exactly why the per-family breakdown is a gate criterion and not a
footnote.

## Caveats that must travel with these numbers

- **Class balance is 50/50 by construction.** Brute-force k-NN without FAISS
  forced a subsample (12k train / 8k test). The real positive rate at host-day is
  2.1e-05. Balanced-class PR-AUC is far more flattering than deployment.
- **No JA4 baseline.** No Zeek in the environment, so the primary bar (§3c) is
  unmeasured. This is why the verdict is INCONCLUSIVE and not a pass — the gate
  refused to rule on half the criteria, which is the intended behaviour.
- **No IOC baseline.** No abuse.ch feed available in the sandbox.
- **Flow level, not host-day.** Wrong unit for reporting per §5; right unit for
  detecting a collapse-sized effect with usable power.
- **Backends are fallbacks:** numpy brute-force k-NN, numpy logistic. Install
  faiss-cpu and xgboost before quoting timings or the supervised comparison.

## What would change this conclusion

A JA4+ baseline that beats 0.8698 on these held-out families. That is the one
number most likely to overturn the reading above, and it is exactly the number
the environment could not produce. Getting Zeek installed is therefore the
highest-value next action for Track A.
