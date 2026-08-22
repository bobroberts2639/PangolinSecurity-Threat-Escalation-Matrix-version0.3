# Project Tiresias — Phase 1 harness

**Internal codename:** Tiresias · **External name:** Threat Trajectory Analysis
**Components:** ARGUS (detector) · MNEMOSYNE (embedding reference store)

A one-person, public-data feasibility test of embedding-similarity threat
detection. The deliverable is not a product — it's a verdict, and specifically the
answer to one question:

> Is ARGUS learning **behaviour**, or memorising **infrastructure**?

Everything here exists to answer that honestly and fast.

---

## Run it right now

The harness runs on a bare interpreter with only numpy and pandas, so you can
sanity-check it before Zeek finishes installing:

```bash
export PYTHONPATH=src
python -m tiresias.cli selftest --regime behavioural   # expect GO
python -m tiresias.cli selftest --regime ioc_only      # expect KILL
python run_tests.py                                    # 56 tests
```

The `ioc_only` self-test is the important one. It builds a corpus where malicious
flows are statistically identical to benign traffic in every behavioural
dimension and differ *only* in which server they contact. If the harness returns
anything but KILL on that corpus, it cannot tell an IOC matcher from a
behavioural detector, and no real result from it should be trusted.

## The real week-one sequence

The whole chain is a Makefile target:

```bash
make check      # environment + backends + 56 tests
make week1      # zeek -> labels -> features -> split -> baselines -> ablate -> writeup
```

Or step by step:

```bash
# 0. Which CTU-13 scenarios share a family? (Read this before splitting.)
python -m tiresias.cli ctu13-labels --scenarios 1 2 3 4 5 6 7 8 9 10 11 12 13

# 1. CTU-13 binetflow labels -> Zeek uids
python -m tiresias.cli ctu13-labels --binetflow capture20110810.binetflow \
    --zeek-dir data/zeek/ctu13-01 --scenario 1 --out data/labels/ctu13-01.csv

# 2. Zeek -> features, once per capture
python -m tiresias.cli extract --zeek-dir data/zeek/ctu13-01 \
    --capture ctu13-01 --label-file data/labels/ctu13-01.csv \
    --out data/features/ctu13-01.parquet

# 3. Family-disjoint split, frozen to disk, with the leak check
python -m tiresias.cli split --features 'data/features/*.parquet' \
    --out-dir splits/v1 --n-test-families 5

# 4. The two baselines ARGUS has to beat
python -m tiresias.cli baselines --features 'data/features/*.parquet' \
    --split-dir splits/v1 \
    --feodo data/iocs/feodo_ipblocklist.csv --threatfox data/iocs/threatfox.json

# 4b. Is dst_port behaviour or infrastructure? (dropped by default)
python -m tiresias.cli port-audit --features 'data/features/*.parquet' \
    --split-dir splits/v1

# 5. THE ABLATION
python -m tiresias.cli ablate --features 'data/features/*.parquet' \
    --split-dir splits/v1 --out-dir results/week1 --thresholds THRESHOLDS.md

# 6. The one-pager, numbers transcribed by machine
python -m tiresias.cli writeup --result results/week1/ablation_result.json \
    --split-dir splits/v1 --baselines results/week1/baselines.json \
    --out results/week1/writeup.md
```

Exit codes are meaningful: `ablate` returns 2 on KILL, `ctu13-labels` returns 3
when label alignment falls below 50%. Both can gate a script.

`example_ablation.png`, `example_ablation_report.txt` and `example_writeup.md` are
real output from the synthetic fixture, so you can see the shape of the
deliverable before the data lands.

## The CTU-13 adapter, and the trap in it

CTU-13 ships bidirectional NetFlow labels alongside the PCAPs. Zeek reads the
PCAP and produces its own records keyed by `uid`. The two share no identifier, so
labels are *aligned* by 5-tuple within a time window — and the match rate is
reported, because a poor alignment invalidates everything downstream rather than
merely degrading it.

Three things it handles that will otherwise bite:

**Scenario is not family.** Scenarios 1, 2 and 9 are all Neris; 3, 4, 10 and 11
are all Rbot; 5 and 13 are both Virut. Using scenario as the split unit would put
the same malware on both sides of a "family-disjoint" split. `--scenarios` prints
the grouping so you see it before splitting, not after.

**Background is not benign.** CTU-13's third class is *unverified* traffic, not
confirmed-clean traffic. Counting it as benign inflates the negative class and
flatters your false-positive rate. Excluded by default; `--background benign` is
available and gets recorded in the report.

**Timestamps are naive local time.** CTU captured in Prague, so August 2011 flows
are CEST while Zeek writes UTC epoch. Treating one as the other silently drops
the match rate to near zero — which looks like a data problem rather than a
timezone one. The adapter estimates the offset, applies it, and prints what it
applied.

## MCFP, and the family-attribution trap

`mcfp` discovers Malware Capture Facility captures and attributes them to
families — which is what gives the split enough family diversity to mean
anything, and what partially answers CTU-13's 2011 problem.

The trap is the same shape as the CTU-13 one, one level up. MCFP directories are
named `CTU-Malware-Capture-Botnet-45` — that number is a capture ID, not a
family. If you cannot attribute a capture and you label it `unknown`, then every
unattributed capture shares a family label, and the splitter will treat dozens of
unrelated samples as **one coherent family** and put them all on one side. The
test set looks well-populated and means nothing, and nothing downstream
complains.

So unattributed captures are **excluded, not labelled `unknown`**, and
`manifest_is_usable` refuses a manifest with too few distinct families.

Attribution precedence, with the source recorded on every row so a reviewer can
see how much of the corpus rests on the weakest link:

1. Explicit override you supply
2. MalwareBazaar `signature` looked up by sample hash
3. Family name in the capture directory or README — **weakest**, and the report
   tells you what fraction of labels came from it
4. Nothing → excluded

The module does no network I/O. It parses pages you have already saved, which
keeps the logic testable offline and the download under your control;
`fetch_plan` prints the exact curl commands.

## Install

```bash
pip install -r requirements.txt
```

Everything except numpy and pandas is optional — the harness degrades to slower
or weaker implementations rather than refusing to run, and the report says which
backend it used. Install `faiss-cpu` and `xgboost` before trusting timings or the
supervised comparison.

## Layout

| Path | What it is |
|---|---|
| `src/tiresias/features.py` | Feature schema with **group tags**. The ablation is a filter over tags, not a hand-edited column list. |
| `src/tiresias/zeek_extract.py` | Zeek TSV/JSON → Parquet; flow, timing and beaconing features. |
| `src/tiresias/ctu13.py` | CTU-13 binetflow label alignment, scenario→family table, timezone recovery. |
| `src/tiresias/mcfp.py` | MCFP capture discovery and family attribution with exclusion rules. |
| `src/tiresias/split.py` | Family-disjoint splitter, frozen to disk, plus the shared-infrastructure leak check. |
| `src/tiresias/baselines.py` | JA4+ matcher and the time-lagged IOC baseline. |
| `src/tiresias/models.py` | Encoder, MNEMOSYNE k-NN retrieval, supervised baseline. |
| `src/tiresias/metrics.py` | PR-AUC, precision@FPR, paired bootstrap CIs. |
| `src/tiresias/ablation.py` | The runner and the verdict logic. |
| `src/tiresias/portaudit.py` | Measures whether `dst_port` acts as a family fingerprint. |
| `src/tiresias/report.py` | Week-one one-pager assembled from the JSON artefacts. |
| `src/tiresias/synth.py` | Synthetic fixtures with known-correct verdicts. Never evidence. |
| `THRESHOLDS.md` | Pre-registered decision boundaries, machine-read by the runner. |
| `DECISIONS.md` | Every judgment call and why. |

## Five design decisions worth knowing

**Feature groups, not column lists.** Every feature carries a group tag, and the
ablation strips by tag. `assert_ablation_is_clean` then re-checks the resolved
set. The classic way to get a falsely reassuring ablation is to leave one
destination-identifying column in by accident; this makes that a raised
exception rather than a quiet win.

**`dst_port` is dropped from the ablated arm by default.** A C2 endpoint is an
`ip:port` pair — Feodo Tracker publishes IOCs as `(dst_ip, dst_port)` and
ThreatFox encodes C2 as `ip:port`. The feeds this project benchmarks against
treat the port as part of the indicator, so keeping it would leave half the
endpoint inside the "behaviour only" arm. The behavioural content — protocol
choice — already survives via Zeek's `service` field, so the cost is small.
`port-audit` checks that reasoning against your corpus; `--keep-port` overrides.

**Server-side fingerprints count as destination identity.** JA4S, JA4TS and JA4X
fingerprint *the server*, not the malware's behaviour. Leaving them in the
ablated arm would let infrastructure back in through a side door. JA4 and JA4H
(client-side) survive.

**The IOC baseline is time-lagged.** Matching against today's feed gives the
defender knowledge from the future and makes the baseline look weak. Each flow
at time *t* is matched only against IOCs whose `first_seen_utc` precedes *t*.
The report prints both numbers so you can see how much the naive version
flatters itself.

**The encoder fits on train only.** Standardisation statistics and categorical
vocabularies both. Fitting on the full frame is a quiet, common leak.

**The verdict is gated on the baselines.** A detector that loses to a free JA4+
matcher, or to a threat-intel feed applied as it arrived, is not a result however
well it survives the ablation. Without `baselines.json` the runner returns
INCONCLUSIVE rather than issuing GO on half the criteria.

**Collapse is measured as a skill score, not an absolute margin.** `(PR-AUC −
trivial) / (1 − trivial)`. An absolute margin over trivial means two different
things at 1% positives and at 60%, and your real folds and your fixtures sit at
opposite ends of that range.

**The bootstrap is paired and stratified.** Both arms are scored on the same
resampled rows, because they're evaluated on the same test set — reporting two
independent intervals throws away the pairing and makes the comparison look far
noisier than it is.

## How to read the verdict

| Verdict | Meaning |
|---|---|
| **GO** | Ablated performance holds up, beats both baselines, and generalises across held-out families. The signal is behavioural. |
| **CONTINUE-WITH-CONSTRAINTS** | Real degradation, well clear of collapse. Proceed, but narrow the external claim to what the ablated result supports. |
| **INCONCLUSIVE** | The point estimate suggests a large drop but the CI can't distinguish it from noise. A sample-size finding, not a null result. |
| **KILL** | Ablated performance collapses toward trivial, loses to a baseline, or holds on only a minority of families. |

The **ablated** number is the real number. The with-identity number is an upper
bound of no scientific interest.

## Two honest caveats

**The thresholds were adopted, not reconciled.** `THRESHOLDS.md` was derived from
the Phase 1 methodology rather than copied from `phase1-solo-runbook.md`, which
was unavailable. It was adopted deliberately on 2026-08-15, before any result
existed on real data — which is the property that makes pre-registration work. If
the runbook resurfaces and disagrees, record it in `DECISIONS.md`; do not change
these after seeing results.

**CTU-13 is from 2011.** Its TLS and JA4 fingerprints are not representative of
2026 traffic. Fine for testing whether the mechanism generalises across families;
not sufficient for a current-threat coverage claim. Pull the Malware Capture
Facility archive for family diversity and recency, and say this out loud in the
writeup before a reviewer says it for you.

## Not in scope for week one

Metis / Stackelberg game theory, Pythia / the generation engine, Track B OT data,
neural encoders, and any product surface. All of it is gated behind a verdict
from this harness.
