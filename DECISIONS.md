# Decisions log — Project Tiresias Phase 1

Every judgment call, with a one-line reason. A month from now this file is what
makes results defensible instead of hand-wavy.

Format: `YYYY-MM-DD — decision — reason`

---

## Pre-populated by the harness build (2026-08-08)

These were made while writing the code. Review them; overrule any you disagree
with, but overrule them *here*, in writing.

**Thresholds are reconstructed, not copied.** `THRESHOLDS.md` was derived from the
Phase 1 methodology because `phase1-solo-runbook.md` was unreachable when the
harness was written. ~~Action required: reconcile before the first real run.~~
**RESOLVED 2026-08-15** — adopted as the pre-registration; see "Pre-registration
adopted" below.

**DuckDB over SQLite.** Reads Parquet directly, columnar aggregation over millions
of flows without a load step, and window functions that make the time-lagged IOC
baseline nearly a one-liner. SQLite's only advantage is ubiquity, which a
one-person box doesn't need.

**Parquet over CSV past raw ingest.** Typed, columnar, ~10x smaller.

**JA4S, JA4TS, JA4X classed as destination identity.** They fingerprint the
server, not the malware's behaviour, so they belong in the ablated-away group.
This is the decision most likely to be argued with, and the one that most
protects the credibility of the ablation.

**`dst_port` is DROPPED from the ablated arm by default.** ~~Action required:
check whether one port dominates a family.~~ **RESOLVED 2026-08-15.** Decided on
the indicator-format argument, which does not depend on the corpus: a C2 endpoint
is an `ip:port` pair, Feodo Tracker publishes IOCs as `(dst_ip, dst_port)` and
ThreatFox encodes C2 as `ip:port`. The feeds this project benchmarks against
treat the port as part of the indicator, so keeping it would leave half the C2
endpoint inside the arm that is supposed to contain no destination identity.
The behavioural reading of the port — protocol choice — is already carried by
Zeek's `service` field, which is in the PROTOCOL group and survives, so the cost
of dropping is small. `--keep-port` overrides; `make port-audit` reports
dominant-port share per family and port→family NMI so the decision can be
checked against real data and the numbers recorded here.

**Benign flows split by capture, not by flow.** Flows from one capture share a
host and an environment; splitting them across folds leaks.

**Unlabelled CTU-13 flows treated as benign.** Standard convention for background
traffic, but it is a convention and it inflates the negative class with traffic
nobody verified. Worth revisiting if false-positive numbers look implausibly good.

**Families under `min_flows_per_family` excluded, not held out.** A test family
with 12 flows produces a metric whose confidence interval is wide enough to mean
nothing. Excluded families are logged, not dropped silently.

**Test families sampled across the size distribution.** Uniform sampling risks an
all-tiny or all-huge test set, either of which makes the aggregate unreadable.

**Hashed one-hot for categoricals, 64 buckets.** Bounds vector width and lets
unseen test values land in *some* bucket rather than being silently dropped.
Collisions are the cost; 64 was chosen for runtime on the brute-force fallback
and should be raised once FAISS is installed.

**Numeric features clipped to ±10 standard deviations.** One 10^9-byte flow
otherwise dominates every Euclidean distance in the index.

**PR-AUC as the headline metric, not ROC-AUC.** With this class imbalance ROC-AUC
is flattering and misleading.

**Bootstrap is stratified by class.** With severe imbalance an unstratified
resample occasionally draws very few positives, inflating the interval for a
reason that has nothing to do with the models.

**Tie-aware average precision in the numpy fallback.** The JA4 baseline is
integer-valued and produces enormous tie groups; a tie-naive AP would understate
the baseline ARGUS has to beat. (Found by a failing test, not by inspection.)

**CI interpreted conditionally on the direction of the point estimate.** A CI
containing zero means "no detectable difference". If the point estimate is
already inside the behavioural bound, that is the *strongest* GO, not an
inconclusive result. Only a large point estimate with a zero-straddling CI is a
sample-size problem. (The first version of the verdict logic got this backwards
and a test caught it.)

**Synthetic fixture distributions deliberately overlap.** An earlier version made
malicious and benign perfectly separable, which drove PR-AUC to 1.000 and would
have let a pipeline bug costing several points of precision pass unnoticed.

## CTU-13 adapter (2026-08-08)

**Scenario is never used as the split unit; family is.** Scenarios 1/2/9 are all
Neris, 3/4/10/11 all Rbot, 5/13 both Virut. Splitting on scenario would put the
same malware on both sides of a "family-disjoint" split — the exact leak the
design exists to prevent. `ctu13-labels --scenarios` prints the grouping.

**The scenario→family table is from the literature, not the dataset file.**
Verification status 2026-08-15: the Stratosphere page
(https://www.stratosphereips.org/datasets-ctu13) confirms thirteen scenarios and
the capture-directory mapping, but serves the malware names as a JPEG ("Table
3"), so the page text cannot confirm them. **Action remaining:** read Table 3 on
the page, or the source paper — Garcia et al., *An empirical comparison of botnet
detection methods*, Computers & Security 45 (2014) 100–123,
doi:10.1016/j.cose.2014.05.011 — and confirm the seven family names.

**Capture directory number ≠ scenario number.** Scenario 1 is
`CTU-Malware-Capture-Botnet-42`, scenario 13 is `-54`. The Makefile previously
inferred the scenario by grepping a trailing number from the directory name,
which reads 42 and attaches the wrong family — found while pulling the reference.
Now resolved through `ctu13.scenario_from_capture_name`, which returns None
rather than guessing.

**`.biargus` is not `.binetflow`.** The per-capture directories ship binary Argus
data; the CSV labelled netflows are in `CTU-13-Dataset.tar.bz2`. `load_binetflow`
detects the binary extension and tells you the `ra` command to convert, rather
than failing inside the CSV parser.

**CTU-13 background traffic excluded by default.** It is unverified, not
confirmed benign. `--background benign` is available and the choice is printed in
the alignment report, but the default should stay `exclude`.

**Labels aligned to Zeek by 5-tuple within ±2 s, and the match rate is reported.**
Argus and Zeek disagree on flow boundaries. Two seconds is generous enough to
join without matching unrelated reconnections to the same host. Below 50% match
the CLI exits non-zero; between 50 and 80% the corpus is a biased subset of the
capture and the rate must be quoted alongside any result.

**Timezone offset auto-detected from the median gap, snapped to the half hour.**
binetflow `StartTime` is naive local (Prague, CEST in August 2011); Zeek `ts` is
UTC epoch. Guessing wrong is harmless because the match rate is reported either
way — but not guessing at all makes a timezone bug look like a data bug.

**Plot legend names the backend that actually ran.** Labelling a bar "XGBoost"
when the numpy fallback produced it is a small lie that someone eventually
catches, and that plot is going in decks.


## Writeup and MCFP (2026-08-08)

**The writeup transcribes numbers by machine and leaves interpretation blank.**
The place a one-pager most often goes wrong is a stale number copied by hand from
an earlier run. The sections that matter -- what surprised you, what you would do
differently, what would change your mind -- are prompts, not generated text. A
writeup that argues its own conclusion is worth nothing to the reader.

**The writeup refuses to hide an unreconciled threshold file.** If the run used
default thresholds it says so in bold and tells you not to circulate the page.

**A missing IOC baseline is called out in the writeup, not silently omitted.** It
is the baseline most likely to kill the project; an incomplete result should look
incomplete.

**Unattributed MCFP captures are EXCLUDED, never labelled 'unknown'.** A shared
'unknown' label would make the splitter treat dozens of unrelated samples as one
coherent family and put them all on one side -- a test set that looks
well-populated and means nothing. This is the same trap as scenario-vs-family,
one level up.

**Attribution source is recorded per row, and capture-name matches are marked
weak.** The report prints what fraction of labels came from the directory name so
a reviewer can see how much of the corpus rests on the weakest source.
**Action required:** spot-check a sample of capture-name attributions against
MalwareBazaar before they drive a split.

**mcfp does no network I/O.** It parses pages already saved to disk. Keeps the
logic testable offline and the (large, restartable) download under your control.

## Pre-registration adopted (2026-08-15)

**THRESHOLDS.md adopted as the Phase 1 pre-registration.** The runbook was not
available, so the values were derived from the methodology rather than copied.
Adopted deliberately and *before any result existed on real data*, which is the
property that makes pre-registration work; provenance matters less than
fixed-in-advance. If the runbook resurfaces and disagrees, record it here — do
not change thresholds after seeing results.

**Baselines wired into the verdict.** Previously `_decide` never saw
`baselines.json`, so a detector could return GO while losing to a free JA4+
matcher — two of the four GO criteria were simply unenforced. Now: losing to
either baseline is a KILL, and if no baselines are supplied the runner returns
INCONCLUSIVE rather than issuing GO on half-checked criteria.

**The strongest IOC lag is the comparator.** Beating only the weakest
configuration of a baseline is not beating the baseline.

**Collapse measured by skill score, not an absolute margin over trivial.**
`(PR-AUC − trivial) / (1 − trivial)`, floor 0.10. The old `+0.05` absolute margin
was silently scale-dependent — near-worthless at 1% positives, demanding at 60% —
and real folds and synthetic fixtures sit at opposite ends of that range. A raw
lift ratio (3× trivial) fails at the other end: above 33% positives it exceeds
1.0 and nothing can pass.

**Both changes tighten the criteria, and were made before any real result.**
Tightening in advance is always safe; the direction that corrupts a
pre-registration is loosening after seeing data.

**Test fixture rebalanced to 3000 benign vs ~960 malicious.** At near-balance the
trivial baseline is high enough that the skill floor stops discriminating, and
the ioc_only fixture was being killed by the family criterion instead of the
collapse criterion it exists to exercise. Caught by a test asserting the
*mechanism*, not just the verdict — worth keeping that assertion style.

## Real-data findings (2026-08-15)

**Host-day key includes the capture.** `src_ip|date` merged different scenarios
into one host-day (71 of 229 keys); Virut's malicious host-days were being
absorbed into Rbot's. Key is now `capture|src_ip|date`.

**REVERSED: CTU-13 background traffic is now INCLUDED as the benign population,
tagged `unverified`.** The earlier decision to exclude it was right about label
quality and wrong about consequences: excluding it leaves 307 benign host-days,
where the runbook's 1e-4/1e-5 FPR operating points need 10,000-100,000.
Background supplies ~3.2M host-days. Operator-experienced FPR is alerts per
monitored host-day across all hosts, which is what background represents. Errs
conservative: undetected malice in background that the detector flags counts
against us as a false positive.

**Per-family host-day mass is thin and constrains the claim.** rbot 22, neris 12,
nsis.ay 9, virut 3, murlo 2, menti 1, sogou 1. Only three families have enough
malicious host-days to hold out meaningfully. State this in the writeup.

**Packet direction split is an approximation.** binetflow reports a combined
packet count and source bytes; per-direction packets are apportioned by the byte
ratio. Recorded because the direction features are otherwise silently wrong.

**`service` is left null on the binetflow path**, not inferred from the port.
Deriving it from the port would smuggle port identity back in under another name,
straight past the ablation.

**Host-day aggregation built; CTU-13 gives 1.98M working host-days but only 42
malicious.** FPR operating points are now measurable (budgets of 198 and 19.8 FP
host-days at 1e-4/1e-5). But held-out recall intervals are 0.36-0.62 wide, so the
family-disjoint go/kill comparison is underpowered on CTU-13 alone.
**Consequence:** the §3f ablation runs now at flow level as a mechanism check
(ample power for a collapse-sized effect); the host-day family-disjoint decision
waits for MCFP positive mass. Do not report an underpowered family-disjoint
number as the Phase 1 result.

**Sealing moved to the host-day, not the flow.** A sealed host-day is entirely
absent from the working set, so no fragment of it can inform a model later tested
on it. Verified: zero key overlap between working and sealed.

**Beaconing at host-day is computed over the host's connections that day**, not
per (host, destination) pair. The per-pair version needs sorted times per pair
and does not stream; 20M flows will not fit in memory.

---

## Week 1 — add yours below

<!-- 2026-08-__ — decision — reason -->
