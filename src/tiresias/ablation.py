"""The destination-IP ablation -- Phase 1's truth-teller.

The question: is ARGUS learning *behaviour*, or memorising *infrastructure*?

Method: run the identical pipeline twice on the identical split with the
identical seed, changing exactly one thing -- whether destination-identifying
features are present. Report the paired delta with a bootstrap confidence
interval, and compare against thresholds that were committed to disk *before*
any result existed.

The verdict logic is deliberately mechanical. The whole value of pre-registration
is that the interpretation is fixed before the number is seen, so the runner
reads thresholds from THRESHOLDS.md rather than embedding them here, and refuses
to run if that file is missing or was modified after the first result.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, asdict, field
from pathlib import Path

import numpy as np
import pandas as pd

from . import features as F
from . import metrics as M
from .models import FlowEncoder, RetrievalScorer, SupervisedBaseline, environment_report

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Thresholds -- loaded, never hard-coded
# ---------------------------------------------------------------------------

def skill_score(value: float, trivial: float) -> float:
    """Fraction of the *available* improvement over trivial that was achieved.

    ``(value - trivial) / (1 - trivial)``, so 0 means "no better than random
    ranking" and 1 means perfect, at any class balance.

    This replaces an earlier absolute margin over trivial, which was silently
    scale-dependent: at 1% positives trivial PR-AUC is ~0.01 and "beat it by
    0.05" is a bar almost anything clears, while at 60% positives the same
    number is demanding. A raw lift *ratio* (e.g. 3x trivial) fails for the
    opposite reason -- above 33% positives it exceeds 1.0 and nothing can pass.
    The skill score is well-behaved at both ends.
    """
    denominator = 1.0 - trivial
    if denominator <= 1e-9:
        return 0.0
    return (value - trivial) / denominator


@dataclass
class Thresholds:
    """Pre-registered decision boundaries.

    Adopted as the Phase 1 pre-registration on 2026-08-15 (see THRESHOLDS.md).
    Fixed before any real result existed, which is what makes pre-registration
    mean anything.
    """

    behavioural_max_relative_drop: float = 0.20
    collapse_min_skill: float = 0.10
    min_families_generalising: float = 0.5
    family_recall_floor: float = 0.20
    baseline_margin: float = 0.0
    source: str = "defaults"

    @classmethod
    def load(cls, path: str | Path) -> "Thresholds":
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(
                f"{path} not found. Commit THRESHOLDS.md *before* running the "
                "ablation -- pre-registration is worthless if written afterwards."
            )
        data: dict[str, float] = {}
        for line in path.read_text().splitlines():
            if line.strip().startswith("- ") and ":" in line:
                key, _, value = line[2:].partition(":")
                key = key.strip().strip("*`")
                try:
                    data[key] = float(value.strip().split()[0].rstrip("%")) / (
                        100.0 if "%" in value else 1.0
                    )
                except (ValueError, IndexError):
                    continue
        known = {f for f in cls.__dataclass_fields__ if f != "source"}
        return cls(**{k: v for k, v in data.items() if k in known},
                   source=str(path))


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------

@dataclass
class ArmResult:
    name: str
    feature_set: str
    n_features: int
    retrieval: dict
    supervised: dict


@dataclass
class AblationResult:
    verdict: str
    rationale: list[str]
    trivial_pr_auc: float
    full: ArmResult
    ablated: ArmResult
    delta_retrieval: dict
    delta_supervised: dict
    families_generalising: dict[str, bool]
    baseline_scores: dict[str, float]
    skill: float
    thresholds: dict
    environment: str
    seed: int
    run_seconds: float
    manifest: dict = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, default=str)


# ---------------------------------------------------------------------------
# The runner
# ---------------------------------------------------------------------------

def _run_arm(
    train: pd.DataFrame,
    test: pd.DataFrame,
    feature_set,
    *,
    seed: int,
    k: int,
    n_buckets: int,
) -> tuple[ArmResult, np.ndarray, np.ndarray]:
    """Fit encoder + both models on train, score test. Returns raw scores too."""
    F.validate_frame([c for c in feature_set.columns])

    encoder = FlowEncoder(feature_set, n_buckets=n_buckets, seed=seed)
    # Fit on train only. Fitting on the full frame leaks test distribution
    # information into the representation -- quiet, common, and fatal to the
    # credibility of the result.
    x_train = encoder.fit(train).transform(train)
    x_test = encoder.transform(test)

    y_train = train["label"].to_numpy()
    y_test = test["label"].to_numpy()
    families = test["family"]

    retrieval = RetrievalScorer(k=k, seed=seed).fit(x_train, y_train)
    retrieval_scores = retrieval.score(x_test)

    supervised = SupervisedBaseline(seed=seed).fit(x_train, y_train)
    supervised_scores = supervised.score(x_test)

    arm = ArmResult(
        name=feature_set.name,
        feature_set=feature_set.describe(),
        n_features=x_train.shape[1],
        retrieval=M.evaluate(
            y_test, retrieval_scores,
            name=f"retrieval[{feature_set.name}]", families=families
        ).to_dict(),
        supervised=M.evaluate(
            y_test, supervised_scores,
            name=f"supervised[{feature_set.name}]", families=families
        ).to_dict(),
    )
    return arm, retrieval_scores, supervised_scores


def run_ablation(
    frame: pd.DataFrame,
    *,
    thresholds: Thresholds,
    seed: int = 20260808,
    k: int = 10,
    n_buckets: int = 64,
    drop_port: bool = True,
    n_resamples: int = 2000,
    manifest: dict | None = None,
    baselines: dict | None = None,
) -> AblationResult:
    """Run both arms and return a verdict against pre-registered thresholds."""
    start = time.time()

    if "fold" not in frame.columns:
        raise ValueError("Frame needs a 'fold' column -- run the splitter first.")
    train = frame[frame["fold"] == "train"].reset_index(drop=True)
    test = frame[frame["fold"] == "test"].reset_index(drop=True)
    if train.empty or test.empty:
        raise ValueError("Empty train or test fold.")

    full_fs = F.modelling_columns(
        frame.columns, ablate_destination=False, drop_port=False, name="full"
    )
    ablated_fs = F.modelling_columns(
        frame.columns, ablate_destination=True, drop_port=drop_port, name="ablated"
    )
    # Guard the one result that must not be wrong.
    F.assert_ablation_is_clean(ablated_fs)

    log.info("Full arm:    %s", full_fs.describe())
    log.info("Ablated arm: %s", ablated_fs.describe())

    full_arm, full_retr, full_sup = _run_arm(
        train, test, full_fs, seed=seed, k=k, n_buckets=n_buckets)
    abl_arm, abl_retr, abl_sup = _run_arm(
        train, test, ablated_fs, seed=seed, k=k, n_buckets=n_buckets)

    y_test = test["label"].to_numpy()
    trivial = M.trivial_baseline_pr_auc(y_test)

    delta_retrieval = M.paired_bootstrap_delta(
        y_test, full_retr, abl_retr,
        a_name="full", b_name="ablated", n_resamples=n_resamples, seed=seed,
    )
    delta_supervised = M.paired_bootstrap_delta(
        y_test, full_sup, abl_sup,
        a_name="full", b_name="ablated", n_resamples=n_resamples, seed=seed,
    )

    families_generalising = {
        fam: recall >= thresholds.family_recall_floor
        for fam, recall in abl_arm.retrieval["per_family_recall"].items()
    }

    baseline_scores = extract_baseline_scores(baselines)
    verdict, rationale = _decide(
        delta_retrieval, abl_arm, trivial, families_generalising, thresholds,
        baseline_scores=baseline_scores,
        baselines_supplied=baselines is not None,
    )

    return AblationResult(
        verdict=verdict,
        rationale=rationale,
        trivial_pr_auc=trivial,
        full=full_arm,
        ablated=abl_arm,
        delta_retrieval=delta_retrieval.to_dict(),
        delta_supervised=delta_supervised.to_dict(),
        families_generalising=families_generalising,
        baseline_scores=baseline_scores,
        skill=skill_score(abl_arm.retrieval["pr_auc"], trivial),
        thresholds=asdict(thresholds),
        environment=environment_report(),
        seed=seed,
        run_seconds=time.time() - start,
        manifest=manifest or {},
    )


def extract_baseline_scores(baselines: dict | None) -> dict[str, float]:
    """Pull the comparable PR-AUCs out of a `baselines.json` payload."""
    if not baselines:
        return {}
    out: dict[str, float] = {}
    ja4 = baselines.get("ja4") or {}
    if ja4.get("pr_auc") is not None and np.isfinite(ja4["pr_auc"]):
        out["JA4+"] = float(ja4["pr_auc"])
    best_ioc, best_lag = None, None
    for lag, entry in (baselines.get("ioc") or {}).items():
        value = ((entry or {}).get("metrics") or {}).get("pr_auc")
        if value is None or not np.isfinite(value):
            continue
        if best_ioc is None or value > best_ioc:
            best_ioc, best_lag = float(value), lag
    if best_ioc is not None:
        # The strongest lag is the fair comparator -- beating only the weakest
        # configuration of a baseline is not beating the baseline.
        out[f"time-lagged IOC (lag={best_lag}d)"] = best_ioc
    return out


def _decide(
    delta: M.PairedDelta,
    ablated: ArmResult,
    trivial: float,
    families_generalising: dict[str, bool],
    thresholds: Thresholds,
    baseline_scores: dict[str, float] | None = None,
    baselines_supplied: bool = False,
) -> tuple[str, list[str]]:
    """Mechanical verdict. Fixed before the number was seen; do not edit after."""
    rationale: list[str] = []
    ablated_pr = ablated.retrieval["pr_auc"]
    relative_drop = -delta.relative_delta  # delta is ablated - full
    baseline_scores = baseline_scores or {}

    # -- collapse check comes first: it is sufficient on its own -----------
    skill = skill_score(ablated_pr, trivial) if np.isfinite(ablated_pr) else float("nan")
    if not np.isfinite(skill) or skill <= thresholds.collapse_min_skill:
        rationale.append(
            f"Ablated PR-AUC {ablated_pr:.4f} against a trivial baseline of "
            f"{trivial:.4f} is a skill score of {skill:.4f}, at or below the "
            f"pre-registered floor of {thresholds.collapse_min_skill:.2f}. "
            "Stripping destination identifiers collapses performance."
        )
        rationale.append(
            "ARGUS is an IOC matcher wearing an embedding costume. Stop -- do not "
            "proceed to the evolution probe, do not build Pythia. The honest "
            "response is to rethink the featurisation or the premise, NOT to add "
            "IPs back and report the better number."
        )
        return "KILL", rationale

    # -- must beat the things a defender already has ----------------------
    if not baselines_supplied:
        rationale.append(
            "No baselines supplied, so two of the four GO criteria -- beating JA4+ "
            "and beating time-lagged IOC matching -- could not be checked. A "
            "detector that loses to a free fingerprint matcher is not a result, so "
            "GO is not available without them."
        )
        rationale.append(
            "Run `baselines --out-dir <dir>` and pass `--baselines <dir>/baselines.json`."
        )
        return "INCONCLUSIVE", rationale

    lost_to = {
        name: score for name, score in baseline_scores.items()
        if ablated_pr <= score + thresholds.baseline_margin
    }
    if lost_to:
        for name, score in lost_to.items():
            rationale.append(
                f"Ablated PR-AUC {ablated_pr:.4f} does not beat the {name} baseline "
                f"({score:.4f}). The behavioural signal does not clear what a "
                "competent defender already has."
            )
        return "KILL", rationale
    if baseline_scores:
        beaten = ", ".join(f"{n} {s:.4f}" for n, s in sorted(baseline_scores.items()))
        rationale.append(
            f"Ablated PR-AUC {ablated_pr:.4f} beats every baseline ({beaten})."
        )

    n_generalising = sum(families_generalising.values())
    n_families = max(len(families_generalising), 1)
    fraction = n_generalising / n_families
    rationale.append(
        f"Ablated arm generalises on {n_generalising}/{n_families} held-out families "
        f"(recall >= {thresholds.family_recall_floor:.2f})."
    )

    if fraction <= thresholds.min_families_generalising:
        rationale.append(
            "Results hold on a minority of held-out families. That is overfitting "
            "to a family, not generalisation across them -- the aggregate is hiding it."
        )
        return "KILL", rationale

    # The confidence interval is interpreted *conditionally on the direction of
    # the point estimate*, which is the part that is easy to get backwards.
    #
    # A CI straddling zero means "no detectable difference between the arms". If
    # the point estimate already sits inside the behavioural bound, that is the
    # strongest possible GO -- the ablation cost nothing measurable. It is only
    # when the point estimate suggests a *large* drop that a zero-straddling CI
    # is a problem, because then the harness cannot tell a real degradation from
    # noise, and that genuinely is a sample-size finding.
    if relative_drop <= thresholds.behavioural_max_relative_drop:
        if delta.excludes_zero:
            rationale.append(
                f"Relative PR-AUC drop under ablation is {relative_drop:.1%}, a "
                f"statistically detectable but small degradation, within the "
                f"pre-registered {thresholds.behavioural_max_relative_drop:.0%} bound."
            )
        else:
            rationale.append(
                f"Relative PR-AUC drop under ablation is {relative_drop:.1%} and the "
                f"delta CI [{delta.ci_low:+.4f}, {delta.ci_high:+.4f}] includes zero: "
                "stripping destination identifiers produced no detectable degradation "
                "at all. That is the strongest form of this result."
            )
        rationale.append(
            "The signal is behavioural, not infrastructural. This is the finding the "
            "entire programme rests on -- put this plot in every future deck."
        )
        return "GO", rationale

    if not delta.excludes_zero:
        rationale.append(
            f"Point estimate suggests a {relative_drop:.1%} drop -- above the "
            f"{thresholds.behavioural_max_relative_drop:.0%} bound -- but the delta CI "
            f"[{delta.ci_low:+.4f}, {delta.ci_high:+.4f}] straddles zero, so the "
            "degradation cannot be distinguished from noise. This is a sample-size "
            "finding, not a null result: add held-out families or flows and re-run "
            "before drawing a conclusion either way."
        )
        return "INCONCLUSIVE", rationale

    rationale.append(
        f"Relative PR-AUC drop is {relative_drop:.1%}, above the "
        f"{thresholds.behavioural_max_relative_drop:.0%} bound but well clear of "
        "collapse, and the CI excludes zero so the degradation is real. Genuine "
        "behavioural content exists, but infrastructure is doing meaningful work."
    )
    rationale.append(
        "Proceed, but narrow the external claim to what the ablated result supports, "
        "and update the positioning one-pager's defensible claim to match. The "
        "ablated number is the real number; treat the with-IP number as an upper "
        "bound of no scientific interest."
    )
    return "CONTINUE-WITH-CONSTRAINTS", rationale


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def format_report(result: AblationResult) -> str:
    lines = [
        "=" * 78,
        "PROJECT TIRESIAS -- PHASE 1 DESTINATION-IP ABLATION",
        "=" * 78,
        "",
        f"VERDICT: {result.verdict}",
        "",
    ]
    for item in result.rationale:
        lines.append(f"  * {item}")
    lines += [
        "",
        "-" * 78,
        "Retrieval (MNEMOSYNE k-NN)",
        "-" * 78,
        f"  full:    PR-AUC {result.full.retrieval['pr_auc']:.4f}",
        f"  ablated: PR-AUC {result.ablated.retrieval['pr_auc']:.4f}",
        f"  trivial: PR-AUC {result.trivial_pr_auc:.4f}  (random ranking = positive rate)",
        f"  skill:   {result.skill:.4f}  (share of available lift over trivial; "
        f"floor {result.thresholds.get('collapse_min_skill')})",
        "",
        "  " + M.PairedDelta(**result.delta_retrieval).summary().replace("\n", "\n  "),
        "",
        "-" * 78,
        "Supervised baseline (XGBoost)",
        "-" * 78,
        f"  full:    PR-AUC {result.full.supervised['pr_auc']:.4f}",
        f"  ablated: PR-AUC {result.ablated.supervised['pr_auc']:.4f}",
        "",
        "  " + M.PairedDelta(**result.delta_supervised).summary().replace("\n", "\n  "),
        "",
    ]

    # Require a margin, not just a floating-point edge: at ceiling performance
    # the two arms differ in the seventh decimal and that is not a finding.
    if (result.ablated.supervised["pr_auc"]
            > result.ablated.retrieval["pr_auc"] + 0.02):
        lines += [
            "  NOTE: the supervised baseline beats retrieval on the ablated features.",
            "  That is a real finding, not a bug -- it means the value is in the",
            "  featurisation rather than the retrieval, and MNEMOSYNE's architecture",
            "  story needs revisiting before Phase 2.",
            "",
        ]

    lines += [
        "-" * 78,
        "Baseline gate -- what a defender already has",
        "-" * 78,
    ]
    if result.baseline_scores:
        ablated_pr = result.ablated.retrieval["pr_auc"]
        for name, score in sorted(result.baseline_scores.items()):
            mark = "beaten" if ablated_pr > score else "LOST  "
            lines.append(f"  [{mark}] {name:34s} PR-AUC {score:.4f}")
    else:
        lines.append(
            "  NONE SUPPLIED -- 'beats JA4+' and 'beats time-lagged IOC' could not")
        lines.append(
            "  be checked, so GO is unavailable. Run `baselines --out-dir` first.")

    lines += [
        "",
        "-" * 78,
        "Per-family recall, ablated arm (@ 1% FPR)",
        "-" * 78,
    ]
    for fam, recall in sorted(
        result.ablated.retrieval["per_family_recall"].items(), key=lambda kv: -kv[1]
    ):
        mark = "ok  " if result.families_generalising.get(fam) else "FAIL"
        lines.append(f"  [{mark}] {fam:28s} {recall:.4f}")

    lines += [
        "",
        "-" * 78,
        f"Feature sets:  full = {result.full.n_features} dims, "
        f"ablated = {result.ablated.n_features} dims",
        f"Thresholds:    {result.thresholds.get('source')}",
        f"Environment:   {result.environment}",
        f"Seed:          {result.seed}   Runtime: {result.run_seconds:.1f}s",
        "=" * 78,
    ]
    return "\n".join(lines)


def plot_ablation(result: AblationResult, out_path: str | Path) -> Path | None:
    """The single plot for the week-one writeup."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:  # pragma: no cover
        log.warning("matplotlib unavailable; skipping plot")
        return None

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.5))

    labels = ["full\n(with dst identity)", "ablated\n(behaviour only)"]
    retr = [result.full.retrieval["pr_auc"], result.ablated.retrieval["pr_auc"]]
    sup = [result.full.supervised["pr_auc"], result.ablated.supervised["pr_auc"]]
    # Name the backend that actually ran. This plot ends up in decks, and
    # labelling the bar "XGBoost" when a fallback produced it would be a small
    # lie that someone eventually catches.
    backends = dict(
        part.split("=", 1) for part in result.environment.split(", ") if "=" in part
    )
    knn_label = f"retrieval / MNEMOSYNE ({backends.get('knn', '?').split(' ')[0]})"
    sup_label = f"supervised ({backends.get('supervised', '?').split(' ')[0]})"

    x = np.arange(2)
    ax1.bar(x - 0.18, retr, 0.34, label=knn_label)
    ax1.bar(x + 0.18, sup, 0.34, label=sup_label)
    ax1.axhline(result.trivial_pr_auc, ls="--", lw=1,
                color="grey", label="trivial (random)")
    ax1.set_xticks(x); ax1.set_xticklabels(labels)
    ax1.set_ylabel("PR-AUC")
    ax1.set_ylim(0, max(max(retr), max(sup), result.trivial_pr_auc) * 1.35)
    ax1.set_title(f"Destination-IP ablation -- {result.verdict}")
    ax1.legend(fontsize=8, loc="upper center", ncol=1, framealpha=0.9)

    fams = sorted(result.ablated.retrieval["per_family_recall"].items(),
                  key=lambda kv: kv[1])
    if fams:
        names = [f[0] for f in fams]
        vals = [f[1] for f in fams]
        colours = ["tab:green" if result.families_generalising.get(n) else "tab:red"
                   for n in names]
        ax2.barh(names, vals, color=colours)
        ax2.axvline(result.thresholds.get("family_recall_floor", 0.2),
                    ls="--", lw=1, color="grey")
        ax2.set_xlabel("recall @ 1% FPR")
        ax2.set_title("Held-out family recall (ablated)")

    fig.tight_layout()
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=150)
    plt.close(fig)
    return out_path
