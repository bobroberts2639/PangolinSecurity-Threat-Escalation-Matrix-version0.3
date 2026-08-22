"""Week-one writeup generator.

§3.6 of the plan: one page, written the same week, while you still remember the
judgment calls. This builds the skeleton from the artefacts the harness already
produced, so the numbers are transcribed by machine rather than by hand -- the
place a one-pager most often goes wrong is a stale number copied from an earlier
run.

What it deliberately does NOT do is write your interpretation. The sections that
matter -- what surprised you, what you would do differently, what would change
your mind -- are left as prompts. A writeup that argues its own conclusion
without a human in the loop is worth nothing to the person reading it.
"""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path


def _load(path: str | Path | None) -> dict | None:
    if not path:
        return None
    path = Path(path)
    if not path.exists():
        return None
    return json.loads(path.read_text())


def _fmt(value, spec: str = ".4f", missing: str = "n/a") -> str:
    try:
        if value is None:
            return missing
        return format(float(value), spec)
    except (TypeError, ValueError):
        return missing


def build_writeup(
    result_path: str | Path,
    *,
    split_dir: str | Path | None = None,
    baselines_path: str | Path | None = None,
    run_date: date | None = None,
) -> str:
    result = _load(result_path)
    if result is None:
        raise FileNotFoundError(
            f"{result_path} not found. Run `ablate` first -- the writeup is "
            "assembled from its output, not written ahead of it."
        )

    split_dir = Path(split_dir) if split_dir else None
    manifest = _load(split_dir / "split_manifest.json") if split_dir else None
    leaks = _load(split_dir / "leak_report.json") if split_dir else None
    baselines = _load(baselines_path)

    run_date = run_date or date.today()
    verdict = result["verdict"]
    abl = result["ablated"]["retrieval"]
    full = result["full"]["retrieval"]
    delta = result["delta_retrieval"]
    trivial = result["trivial_pr_auc"]

    lines: list[str] = []
    add = lines.append

    # ---- header ----------------------------------------------------------
    add(f"# Project Tiresias — Phase 1 Week 1 result")
    add("")
    add(f"**Date:** {run_date.isoformat()} · **Verdict:** **{verdict}** · "
        f"**Seed:** {result['seed']}")
    add(f"**Components:** ARGUS (detector), MNEMOSYNE (reference store)")
    add("")
    add("> Generated from `ablation_result.json`. Numbers are transcribed by "
        "machine; the interpretation sections are yours to fill in.")
    add("")

    # ---- headline --------------------------------------------------------
    add("## The one number")
    add("")
    add("The **ablated** result is the real result. The with-identity number is an "
        "upper bound of no scientific interest.")
    add("")
    add("| | PR-AUC | vs trivial |")
    add("|---|---|---|")
    add(f"| Ablated (behaviour only) | **{_fmt(abl['pr_auc'])}** | "
        f"{_fmt(abl['pr_auc'] - trivial, '+.4f')} |")
    add(f"| Full (with dst identity) | {_fmt(full['pr_auc'])} | "
        f"{_fmt(full['pr_auc'] - trivial, '+.4f')} |")
    add(f"| Trivial (random ranking) | {_fmt(trivial)} | — |")
    add("")
    if result.get("skill") is not None:
        floor = result["thresholds"].get("collapse_min_skill")
        add(f"Skill score (share of available lift over trivial): "
            f"**{_fmt(result['skill'])}** against a floor of {floor}.")
        add("")
    add(f"Paired delta: **{_fmt(delta['delta'], '+.4f')}** "
        f"({_fmt(delta['relative_delta'] * 100 if delta.get('relative_delta') is not None else None, '+.1f')}%), "
        f"{int(delta['ci_level'] * 100)}% CI "
        f"[{_fmt(delta['ci_low'], '+.4f')}, {_fmt(delta['ci_high'], '+.4f')}], "
        f"{delta['n_resamples']} resamples.")
    add("")

    # ---- verdict rationale ----------------------------------------------
    add("## Why that verdict")
    add("")
    for item in result["rationale"]:
        add(f"- {item}")
    add("")
    add(f"Thresholds source: `{result['thresholds'].get('source')}`")
    if str(result["thresholds"].get("source", "")).startswith("defaults"):
        add("")
        add("> **This run used built-in default thresholds, not a committed "
            "`THRESHOLDS.md`.** Pre-registration only counts when the file is on "
            "disk and in version control before the run. Do not circulate.")
    add("")

    gate = result.get("baseline_scores") or {}
    add("### Baseline gate")
    add("")
    if not gate:
        add("**No baselines were supplied**, so 'beats JA4+' and 'beats "
            "time-lagged IOC' could not be checked. GO is unavailable on a "
            "half-checked criteria set.")
    else:
        for name, score in sorted(gate.items()):
            mark = "beaten" if abl["pr_auc"] > score else "**LOST**"
            add(f"- {name}: PR-AUC {_fmt(score)} — {mark}")
    add("")

    # ---- per-family ------------------------------------------------------
    add("## Per-family generalisation (ablated, @1% FPR)")
    add("")
    add("Per-family matters more than the aggregate: four families caught well and "
        "one missed entirely is a different result from mediocrity everywhere, and "
        "the aggregate hides the difference.")
    add("")
    add("| Family | Recall | Clears floor |")
    add("|---|---|---|")
    for fam, recall in sorted(abl["per_family_recall"].items(), key=lambda kv: -kv[1]):
        ok = "yes" if result["families_generalising"].get(fam) else "**no**"
        add(f"| {fam} | {_fmt(recall)} | {ok} |")
    add("")

    # ---- baselines -------------------------------------------------------
    add("## Baselines it had to beat")
    add("")
    if baselines is None:
        add("_No `baselines.json` supplied — rerun `baselines --out-dir` and "
            "regenerate. A result without its baselines is not interpretable._")
    else:
        ja4 = baselines.get("ja4") or {}
        add(f"**JA4+ matching:** PR-AUC {_fmt(ja4.get('pr_auc'))} "
            f"(the thing a competent defender already has for free).")
        add("")
        if baselines.get("skipped_ioc"):
            add("**Time-lagged IOC: NOT RUN.** This is the baseline most likely to "
                "kill the project. The result below is incomplete until it exists.")
        else:
            add("| Lag (days) | Coverage | Naive (cheating) | Median lead | PR-AUC |")
            add("|---|---|---|---|---|")
            for lag, entry in sorted(baselines.get("ioc", {}).items(),
                                     key=lambda kv: float(kv[0])):
                cov = entry["coverage"]
                add(f"| {lag} | {_fmt(cov['coverage'] * 100, '.1f')}% | "
                    f"{_fmt(cov['coverage_without_lag'] * 100, '.1f')}% | "
                    f"{_fmt(cov['median_lead_days'], '.1f')}d | "
                    f"{_fmt(entry['metrics']['pr_auc'])} |")
            add("")
            add("The gap between coverage and 'naive' is how much an IOC baseline "
                "flatters itself by matching against feeds that did not exist yet.")
    add("")

    # ---- corpus ----------------------------------------------------------
    add("## Corpus and split")
    add("")
    if manifest:
        add(f"- Train: {manifest['train_flows']} flows "
            f"({manifest['train_malicious']} malicious), "
            f"{len(manifest['train_families'])} families")
        add(f"- Test: {manifest['test_flows']} flows "
            f"({manifest['test_malicious']} malicious), "
            f"{len(manifest['test_families'])} families")
        add(f"- Held out: {', '.join(manifest['test_families'])}")
        add(f"- Benign strategy: {manifest['benign_strategy']}")
        add(f"- Split hash: `{manifest['content_hash']}` (seed {manifest['seed']})")
    else:
        add("_No split manifest found; pass `--split-dir`._")
    add("")
    add(f"- Feature dimensions: full {result['full']['n_features']}, "
        f"ablated {result['ablated']['n_features']}")
    add(f"- Backends: {result['environment']}")
    add(f"- Runtime: {_fmt(result['run_seconds'], '.1f')}s")
    add("")

    if leaks:
        worst = max(leaks, key=lambda r: r.get("test_flow_fraction", 0.0))
        add("### Shared-infrastructure leak check")
        add("")
        add("| Key | Shared values | Jaccard | Test flows affected |")
        add("|---|---|---|---|")
        for entry in leaks:
            add(f"| {entry['key']} | {entry['shared_values']} | "
                f"{_fmt(entry['jaccard'])} | "
                f"{_fmt(entry['test_flow_fraction'] * 100, '.2f')}% |")
        add("")
        if worst.get("test_flow_fraction", 0) >= 0.05:
            add(f"> Held-out families share `{worst['key']}` with training families "
                f"on {_fmt(worst['test_flow_fraction'] * 100, '.1f')}% of test flows. "
                "A strong un-ablated number may be partly memorisation — which is "
                "exactly what the ablation is there to strip out.")
            add("")

    # ---- the human part --------------------------------------------------
    add("---")
    add("")
    add("## Interpretation — write this yourself")
    add("")
    add("**What surprised me:**")
    add("")
    add("_(the number you did not expect, and what you think caused it)_")
    add("")
    add("**What I would do differently:**")
    add("")
    add("_(the judgment call you are least comfortable with — also log it in "
        "DECISIONS.md)_")
    add("")
    add("**What would change my mind:**")
    add("")
    add("_(name the specific result that would flip this verdict. If you cannot "
        "name one, the experiment was not decisive and the next run needs "
        "redesigning, not rerunning.)_")
    add("")
    add("**Honest caveats to state before anyone else does:**")
    add("")
    if manifest and any("ctu" in f.lower() for f in manifest.get("test_families", [])):
        add("- CTU-13 was captured in 2011; its TLS and JA4 fingerprints are not "
            "representative of current traffic. Necessary, not sufficient.")
    add("- _(add yours)_")
    add("")

    # ---- next step -------------------------------------------------------
    add("## Next step")
    add("")
    add({
        "GO": "Proceed to the §3e hand-built evolution probe. Put the ablation "
              "plot in every future deck — it is the evidence the programme rests on.",
        "CONTINUE-WITH-CONSTRAINTS":
              "Proceed, but narrow the external claim to what the ablated result "
              "supports, and update the positioning one-pager's defensible claim "
              "to match.",
        "INCONCLUSIVE":
              "Do not proceed on this result. Add held-out families or flows and "
              "re-run — the ablation has not been measured precisely enough to "
              "interpret in either direction.",
        "KILL": "Stop. Do not proceed to the evolution probe, do not build Pythia. "
                "Rethink the featurisation or the premise. Do not add destination "
                "identifiers back and report the better number.",
    }.get(verdict, "Unrecognised verdict — check the runner."))
    add("")
    return "\n".join(lines)
