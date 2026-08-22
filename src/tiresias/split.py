"""Family-disjoint splitting, frozen to disk, with an infrastructure leak check.

Two ideas here, both defensive:

1. **Whole families go to one side.** Random flow-level splits leak
   catastrophically -- the same C2 session lands on both sides and you get a
   beautiful, meaningless number. Families are the unit of assignment.

2. **A disjoint split can still leak.** If held-out families share C2
   infrastructure with training families -- the same IPs, /24s or SNIs, which
   happens constantly with bulletproof hosting and shared panels -- then the
   split is "disjoint" in name only, and a model can score well by memorising
   infrastructure it has genuinely already seen. `check_infrastructure_leak`
   quantifies that before you interpret any result.

The split is written once and refuses to overwrite. Regenerating a split after
seeing results is how you silently start tuning on the test set.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, asdict
from pathlib import Path

import numpy as np
import pandas as pd

log = logging.getLogger(__name__)

BENIGN = "benign"


@dataclass
class LeakReport:
    key: str
    shared_values: int
    train_values: int
    test_values: int
    jaccard: float
    test_flows_on_shared: int
    test_flow_fraction: float

    @property
    def severity(self) -> str:
        if self.test_flow_fraction >= 0.25:
            return "SEVERE"
        if self.test_flow_fraction >= 0.05:
            return "MODERATE"
        if self.test_flow_fraction > 0.0:
            return "MINOR"
        return "CLEAN"

    def line(self) -> str:
        return (
            f"[{self.severity:8s}] {self.key:10s} "
            f"shared={self.shared_values:5d} jaccard={self.jaccard:.4f} "
            f"test flows on shared infra={self.test_flows_on_shared} "
            f"({self.test_flow_fraction:.2%})"
        )


@dataclass
class SplitManifest:
    seed: int
    n_test_families: int
    train_families: list[str]
    test_families: list[str]
    train_flows: int
    test_flows: int
    train_malicious: int
    test_malicious: int
    benign_strategy: str
    family_counts: dict[str, int]
    content_hash: str

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, sort_keys=True)


def make_family_disjoint_split(
    frame: pd.DataFrame,
    *,
    n_test_families: int = 5,
    seed: int = 20260808,
    min_flows_per_family: int = 200,
    benign_strategy: str = "stratified",
) -> tuple[pd.DataFrame, SplitManifest]:
    """Assign whole malware families to train or test.

    Parameters
    ----------
    n_test_families
        Hold out several families, not one. A single held-out family cannot
        distinguish "generalises across families" from "happens to work on that
        family", and that distinction is the entire question.
    min_flows_per_family
        Families thinner than this are excluded rather than held out -- a test
        family with 12 flows produces a metric with a confidence interval wide
        enough to mean nothing. Excluded families are recorded, not dropped
        silently.
    benign_strategy
        'stratified' splits benign flows by capture so both sides have benign
        traffic (what you want -- a test set with no negatives cannot measure
        false positives). 'all_train' puts benign only in train, which is
        wrong for evaluation and offered only for debugging.

    Returns
    -------
    (frame with a 'fold' column, manifest)
    """
    rng = np.random.default_rng(seed)

    malicious = frame[frame["label"] == 1]
    counts = malicious["family"].value_counts()
    counts = counts[counts.index != BENIGN]

    eligible = counts[counts >= min_flows_per_family]
    excluded = counts[counts < min_flows_per_family]

    if len(eligible) < n_test_families + 2:
        raise ValueError(
            f"Only {len(eligible)} families have >= {min_flows_per_family} flows; "
            f"need at least {n_test_families + 2} to hold out {n_test_families}. "
            "Pull more of the Malware Capture Facility archive, or lower "
            "min_flows_per_family and record the choice in DECISIONS.md."
        )

    # Sample test families across the size distribution rather than uniformly,
    # so the test set is not accidentally all-tiny or all-huge families.
    ordered = list(eligible.sort_values(ascending=False).index)
    strata = np.array_split(np.array(ordered, dtype=object), n_test_families)
    test_families = sorted(str(rng.choice(stratum)) for stratum in strata if len(stratum))

    # Deduplicate in the unlikely event of collision, topping up from the rest.
    test_families = list(dict.fromkeys(test_families))
    remaining = [f for f in ordered if f not in test_families]
    while len(test_families) < n_test_families and remaining:
        test_families.append(remaining.pop(rng.integers(len(remaining))))
    test_families = sorted(test_families)

    train_families = sorted(f for f in eligible.index if f not in test_families)

    fold = pd.Series("excluded", index=frame.index, dtype=object)
    fold[frame["family"].isin(train_families)] = "train"
    fold[frame["family"].isin(test_families)] = "test"

    benign_mask = frame["label"] == 0
    if benign_strategy == "stratified":
        # Split benign by capture, not by flow: flows from one capture share a
        # host and an environment, so splitting them across folds leaks.
        captures = frame.loc[benign_mask, "capture"].dropna().unique()
        captures = np.sort(captures)
        shuffled = rng.permutation(captures)
        n_test_caps = max(1, int(round(len(shuffled) * 0.3)))
        test_caps = set(shuffled[:n_test_caps])
        fold[benign_mask] = np.where(
            frame.loc[benign_mask, "capture"].isin(test_caps), "test", "train"
        )
    elif benign_strategy == "all_train":
        fold[benign_mask] = "train"
    else:
        raise ValueError(f"Unknown benign_strategy {benign_strategy!r}")

    out = frame.copy()
    out["fold"] = fold.to_numpy()

    train = out[out["fold"] == "train"]
    test = out[out["fold"] == "test"]

    if excluded.size:
        log.warning(
            "Excluded %d families with < %d flows: %s",
            excluded.size, min_flows_per_family, list(excluded.index)[:10],
        )
    if len(test) == 0 or test["label"].sum() == 0:
        raise ValueError("Test fold has no malicious flows; check labels and families.")
    if (test["label"] == 0).sum() == 0:
        raise ValueError(
            "Test fold has no benign flows, so false-positive rate is unmeasurable. "
            "Use benign_strategy='stratified'."
        )

    payload = "|".join(sorted(train_families)) + "||" + "|".join(sorted(test_families))
    manifest = SplitManifest(
        seed=seed,
        n_test_families=len(test_families),
        train_families=train_families,
        test_families=test_families,
        train_flows=int(len(train)),
        test_flows=int(len(test)),
        train_malicious=int(train["label"].sum()),
        test_malicious=int(test["label"].sum()),
        benign_strategy=benign_strategy,
        family_counts={str(k): int(v) for k, v in counts.items()},
        content_hash=hashlib.sha256(payload.encode()).hexdigest()[:16],
    )
    return out, manifest


# ---------------------------------------------------------------------------
# The leak check
# ---------------------------------------------------------------------------

LEAK_KEYS = ("dst_ip", "dst_ip_24", "sni", "http_host", "ja4s", "ja4x")


def check_infrastructure_leak(
    frame: pd.DataFrame, keys: tuple[str, ...] = LEAK_KEYS
) -> list[LeakReport]:
    """Measure shared C2 infrastructure between train and test malicious flows.

    A family-disjoint split whose held-out families talk to the *same servers*
    as the training families is not really testing generalisation. Run this
    before interpreting any result; if it comes back SEVERE, your headline
    number is measuring memorisation and the ablation will say so loudly.
    """
    reports: list[LeakReport] = []
    mal = frame[frame["label"] == 1]
    train = mal[mal["fold"] == "train"]
    test = mal[mal["fold"] == "test"]

    for key in keys:
        if key not in frame.columns:
            continue
        train_vals = set(train[key].dropna().astype(str)) - {"nan"}
        test_vals = set(test[key].dropna().astype(str)) - {"nan"}
        if not train_vals or not test_vals:
            continue
        shared = train_vals & test_vals
        union = train_vals | test_vals
        on_shared = int(test[key].astype(str).isin(shared).sum())
        reports.append(
            LeakReport(
                key=key,
                shared_values=len(shared),
                train_values=len(train_vals),
                test_values=len(test_vals),
                jaccard=len(shared) / len(union) if union else 0.0,
                test_flows_on_shared=on_shared,
                test_flow_fraction=on_shared / len(test) if len(test) else 0.0,
            )
        )
    return reports


def format_leak_reports(reports: list[LeakReport]) -> str:
    if not reports:
        return "No leak-checkable keys present in the frame."
    lines = ["Shared-infrastructure leak check (train vs test, malicious only):"]
    lines += ["  " + r.line() for r in reports]
    worst = max(reports, key=lambda r: r.test_flow_fraction)
    if worst.severity in {"SEVERE", "MODERATE"}:
        lines.append(
            f"\n  WARNING: '{worst.key}' overlaps on {worst.test_flow_fraction:.1%} of "
            "test flows. Held-out families share infrastructure with training "
            "families, so a strong un-ablated result may be memorisation rather "
            "than generalisation. Expect -- and believe -- a large ablation drop."
        )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Freezing
# ---------------------------------------------------------------------------

def freeze_split(
    frame: pd.DataFrame,
    manifest: SplitManifest,
    out_dir: str | Path,
    *,
    overwrite: bool = False,
) -> Path:
    """Write the split assignment and manifest, refusing to clobber by default."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    assignment = out_dir / "split_assignment.csv"
    manifest_path = out_dir / "split_manifest.json"

    if assignment.exists() and not overwrite:
        raise FileExistsError(
            f"{assignment} already exists. The split is frozen on purpose: "
            "regenerating it after seeing results is how test-set tuning starts. "
            "Pass overwrite=True only if no result has been computed yet, and "
            "record why in DECISIONS.md."
        )

    frame[["uid", "family", "label", "fold"]].to_csv(assignment, index=False)
    manifest_path.write_text(manifest.to_json())
    log.info("Froze split to %s (hash %s)", out_dir, manifest.content_hash)
    return assignment


def load_split(frame: pd.DataFrame, out_dir: str | Path) -> pd.DataFrame:
    """Re-apply a frozen split to a feature frame."""
    assignment = pd.read_csv(Path(out_dir) / "split_assignment.csv")
    merged = frame.merge(assignment[["uid", "fold"]], on="uid", how="left")
    missing = int(merged["fold"].isna().sum())
    if missing:
        log.warning("%d flows absent from the frozen split; marked 'excluded'", missing)
        merged["fold"] = merged["fold"].fillna("excluded")
    return merged
