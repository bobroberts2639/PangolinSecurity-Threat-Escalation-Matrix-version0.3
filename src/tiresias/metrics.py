"""Metrics and paired bootstrap confidence intervals.

Three deliberate choices:

* **PR-AUC, not ROC-AUC.** With this class imbalance ROC-AUC is flattering and
  misleading -- a detector can look excellent while its alerts are almost all
  false positives. Average precision is the honest summary.

* **Precision at a fixed low FPR.** The number an operator actually feels. A
  detector at 1% FPR on a link carrying millions of flows is unusable, so the
  default operating points are deliberately strict.

* **Paired bootstrap on the delta.** The ablation compares two models on the
  *same* test rows. Reporting two independent intervals throws away that pairing
  and makes the comparison look far noisier than it is. Resample rows once and
  recompute both arms on the same resample.

If the delta's CI straddles zero, there is no conclusion yet -- that is a
sample-size finding, not a null result, and it is worth saying so plainly rather
than reporting the point estimate as though it meant something.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Callable

import numpy as np
import pandas as pd

try:  # scikit-learn is the intended path
    from sklearn.metrics import average_precision_score, roc_auc_score
    _HAVE_SKLEARN = True
except ImportError:  # pragma: no cover - fallback keeps the harness runnable
    _HAVE_SKLEARN = False


# ---------------------------------------------------------------------------
# Core metrics (self-contained fallbacks so the harness runs anywhere)
# ---------------------------------------------------------------------------

def average_precision(y_true: np.ndarray, scores: np.ndarray) -> float:
    y_true = np.asarray(y_true, dtype=float)
    scores = np.asarray(scores, dtype=float)
    if y_true.sum() == 0 or y_true.sum() == len(y_true):
        return float("nan")
    if _HAVE_SKLEARN:
        return float(average_precision_score(y_true, scores))

    # Tie-aware step-wise average precision: AP = sum (R_n - R_{n-1}) * P_n over
    # *distinct* score thresholds. Naively using per-row cumulative precision
    # gets ties wrong, which matters here because the JA4 baseline is
    # integer-valued and produces enormous tie groups -- scoring it with a
    # tie-naive AP would silently understate the baseline ARGUS has to beat.
    order = np.argsort(-scores, kind="mergesort")
    y = y_true[order]
    s = scores[order]

    tp = np.cumsum(y)
    fp = np.cumsum(1.0 - y)
    # Last index of each tie group.
    group_ends = np.flatnonzero(np.diff(s)) if len(s) > 1 else np.array([], dtype=int)
    group_ends = np.append(group_ends, len(s) - 1)

    tp_at = tp[group_ends]
    fp_at = fp[group_ends]
    precision = np.where((tp_at + fp_at) > 0, tp_at / np.maximum(tp_at + fp_at, 1e-12), 1.0)
    recall = tp_at / y.sum()
    recall_delta = np.diff(np.concatenate([[0.0], recall]))
    return float((recall_delta * precision).sum())


def roc_auc(y_true: np.ndarray, scores: np.ndarray) -> float:
    y_true = np.asarray(y_true, dtype=float)
    scores = np.asarray(scores, dtype=float)
    if y_true.sum() == 0 or y_true.sum() == len(y_true):
        return float("nan")
    if _HAVE_SKLEARN:
        return float(roc_auc_score(y_true, scores))
    order = np.argsort(scores, kind="mergesort")
    ranks = np.empty(len(scores), dtype=float)
    ranks[order] = np.arange(1, len(scores) + 1)
    n_pos = y_true.sum()
    n_neg = len(y_true) - n_pos
    return float((ranks[y_true == 1].sum() - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg))


def precision_recall_at_fpr(
    y_true: np.ndarray, scores: np.ndarray, target_fpr: float
) -> tuple[float, float, float]:
    """Precision, recall and threshold at the highest FPR <= target.

    Returns (precision, recall, threshold).
    """
    y_true = np.asarray(y_true, dtype=float)
    scores = np.asarray(scores, dtype=float)
    neg = scores[y_true == 0]
    if neg.size == 0:
        return float("nan"), float("nan"), float("nan")

    # Threshold at the (1 - target_fpr) quantile of the negative score
    # distribution: by construction at most target_fpr of negatives exceed it.
    threshold = float(np.quantile(neg, 1.0 - target_fpr))
    flagged = scores > threshold
    tp = float(((y_true == 1) & flagged).sum())
    fp = float(((y_true == 0) & flagged).sum())
    fn = float(((y_true == 1) & ~flagged).sum())
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    return precision, recall, threshold


DEFAULT_FPRS = (0.001, 0.01)


@dataclass
class ScoreReport:
    name: str
    n: int
    n_positive: int
    pr_auc: float
    roc_auc: float
    precision_at: dict[str, float]
    recall_at: dict[str, float]
    per_family_recall: dict[str, float]

    def to_dict(self) -> dict:
        return asdict(self)

    def summary(self) -> str:
        lines = [
            f"{self.name}: PR-AUC={self.pr_auc:.4f} ROC-AUC={self.roc_auc:.4f} "
            f"(n={self.n}, positives={self.n_positive})"
        ]
        for key in self.precision_at:
            lines.append(
                f"    @FPR={key}: precision={self.precision_at[key]:.4f} "
                f"recall={self.recall_at[key]:.4f}"
            )
        if self.per_family_recall:
            lines.append("    per-family recall:")
            for fam, rec in sorted(
                self.per_family_recall.items(), key=lambda kv: -kv[1]
            ):
                lines.append(f"      {fam:24s} {rec:.4f}")
        return "\n".join(lines)


def evaluate(
    y_true: np.ndarray,
    scores: np.ndarray,
    *,
    name: str = "model",
    families: pd.Series | np.ndarray | None = None,
    fprs: tuple[float, ...] = DEFAULT_FPRS,
    family_fpr: float = 0.01,
) -> ScoreReport:
    """Full evaluation, including the per-family breakdown.

    The per-family recall matters more than the aggregate. Catching four of five
    held-out families well and one terribly is a very different result from
    mediocre performance across all five, and the aggregate hides the difference.
    """
    y_true = np.asarray(y_true, dtype=float)
    scores = np.asarray(scores, dtype=float)

    precision_at, recall_at = {}, {}
    for fpr in fprs:
        p, r, _ = precision_recall_at_fpr(y_true, scores, fpr)
        precision_at[f"{fpr:g}"] = p
        recall_at[f"{fpr:g}"] = r

    per_family: dict[str, float] = {}
    if families is not None:
        families = pd.Series(np.asarray(families)).reset_index(drop=True)
        _, _, threshold = precision_recall_at_fpr(y_true, scores, family_fpr)
        flagged = scores > threshold
        for fam in sorted(families[y_true == 1].dropna().unique()):
            mask = (families == fam).to_numpy() & (y_true == 1)
            if mask.sum():
                per_family[str(fam)] = float(flagged[mask].mean())

    return ScoreReport(
        name=name,
        n=int(len(y_true)),
        n_positive=int(y_true.sum()),
        pr_auc=average_precision(y_true, scores),
        roc_auc=roc_auc(y_true, scores),
        precision_at=precision_at,
        recall_at=recall_at,
        per_family_recall=per_family,
    )


# ---------------------------------------------------------------------------
# Paired bootstrap
# ---------------------------------------------------------------------------

@dataclass
class PairedDelta:
    metric: str
    a_name: str
    b_name: str
    a_value: float
    b_value: float
    delta: float
    relative_delta: float
    ci_low: float
    ci_high: float
    ci_level: float
    n_resamples: int
    excludes_zero: bool

    def to_dict(self) -> dict:
        return asdict(self)

    def summary(self) -> str:
        # Deliberately neutral wording. A CI containing zero means "no detectable
        # difference" and nothing more; whether that is good news or a
        # sample-size problem depends on the direction and size of the point
        # estimate, which is the caller's job to interpret, not this line's.
        verdict = (
            "difference detectable" if self.excludes_zero
            else "no detectable difference (CI contains zero)"
        )
        return (
            f"{self.metric}: {self.a_name}={self.a_value:.4f} -> "
            f"{self.b_name}={self.b_value:.4f}\n"
            f"    delta={self.delta:+.4f} ({self.relative_delta:+.1%}) "
            f"{int(self.ci_level * 100)}% CI [{self.ci_low:+.4f}, {self.ci_high:+.4f}] "
            f"-- {verdict}"
        )


def paired_bootstrap_delta(
    y_true: np.ndarray,
    scores_a: np.ndarray,
    scores_b: np.ndarray,
    *,
    metric: Callable[[np.ndarray, np.ndarray], float] = average_precision,
    metric_name: str = "PR-AUC",
    a_name: str = "full",
    b_name: str = "ablated",
    n_resamples: int = 2000,
    ci_level: float = 0.95,
    seed: int = 20260808,
    stratify: bool = True,
) -> PairedDelta:
    """Bootstrap the difference b - a, resampling rows once for both arms.

    `stratify` resamples positives and negatives separately, holding the class
    balance fixed across resamples. With severe imbalance an unstratified
    bootstrap occasionally draws a resample with very few positives, which
    inflates the interval for a reason that has nothing to do with the models.
    """
    y_true = np.asarray(y_true, dtype=float)
    scores_a = np.asarray(scores_a, dtype=float)
    scores_b = np.asarray(scores_b, dtype=float)
    if not (len(y_true) == len(scores_a) == len(scores_b)):
        raise ValueError("Paired bootstrap requires identical lengths -- the two "
                         "arms must be scored on the same test rows.")

    rng = np.random.default_rng(seed)
    a_value = metric(y_true, scores_a)
    b_value = metric(y_true, scores_b)

    pos_idx = np.flatnonzero(y_true == 1)
    neg_idx = np.flatnonzero(y_true == 0)
    n = len(y_true)

    deltas = np.empty(n_resamples, dtype=float)
    for i in range(n_resamples):
        if stratify and pos_idx.size and neg_idx.size:
            idx = np.concatenate([
                rng.choice(pos_idx, size=pos_idx.size, replace=True),
                rng.choice(neg_idx, size=neg_idx.size, replace=True),
            ])
        else:
            idx = rng.integers(0, n, size=n)
        yt = y_true[idx]
        deltas[i] = metric(yt, scores_b[idx]) - metric(yt, scores_a[idx])

    deltas = deltas[np.isfinite(deltas)]
    alpha = (1.0 - ci_level) / 2.0
    ci_low = float(np.quantile(deltas, alpha))
    ci_high = float(np.quantile(deltas, 1.0 - alpha))

    delta = b_value - a_value
    relative = delta / a_value if a_value not in (0.0,) and np.isfinite(a_value) else float("nan")

    return PairedDelta(
        metric=metric_name,
        a_name=a_name,
        b_name=b_name,
        a_value=a_value,
        b_value=b_value,
        delta=delta,
        relative_delta=relative,
        ci_low=ci_low,
        ci_high=ci_high,
        ci_level=ci_level,
        n_resamples=int(len(deltas)),
        excludes_zero=bool(ci_low > 0 or ci_high < 0),
    )


def trivial_baseline_pr_auc(y_true: np.ndarray) -> float:
    """PR-AUC of random ranking: the positive rate.

    The reference point for 'collapsed to the trivial baseline' in the kill
    criteria. Without it, a PR-AUC of 0.30 is uninterpretable -- it is excellent
    at 1% positives and worthless at 30%.
    """
    y_true = np.asarray(y_true, dtype=float)
    return float(y_true.mean()) if len(y_true) else float("nan")
