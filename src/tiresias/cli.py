"""Command-line entry points for the Phase 1 harness.

    python -m tiresias.cli extract   --zeek-dir ... --capture ... --out ...
    python -m tiresias.cli split     --features ... --out-dir ...
    python -m tiresias.cli baselines --features ... --split-dir ... [--feodo ...]
    python -m tiresias.cli ablate    --features ... --split-dir ... --out-dir ...
    python -m tiresias.cli selftest  [--regime behavioural|ioc_only]
"""

from __future__ import annotations

import argparse
import glob
import json
import logging
import sys
from pathlib import Path

import pandas as pd

from . import baselines as B
from . import metrics as M
from . import split as S
from . import synth
from . import zeek_extract as Z
from .ablation import Thresholds, format_report, plot_ablation, run_ablation


def _load_features(pattern: str) -> pd.DataFrame:
    paths = sorted(glob.glob(pattern))
    if not paths:
        raise SystemExit(f"No feature files matched {pattern!r}")
    return Z.combine(paths)


# ---------------------------------------------------------------------------

def cmd_extract(args: argparse.Namespace) -> int:
    out = Z.extract_to_parquet(
        args.zeek_dir, args.out,
        capture=args.capture, family=args.family,
        label=args.label, label_file=args.label_file,
    )
    print(f"Wrote {out}")
    return 0


def cmd_ctu13_labels(args: argparse.Namespace) -> int:
    from . import ctu13

    if args.scenarios:
        print(ctu13.check_family_collisions(args.scenarios))
        print()
        print("Scenario -> MCFP capture directory (these numbers DIFFER):")
        for scenario, capture in sorted(ctu13.SCENARIO_CAPTURE.items()):
            print(f"  scenario {scenario:2d}  ->  CTU-Malware-Capture-Botnet-{capture}"
                  f"   [{ctu13.SCENARIO_FAMILY[scenario]}]")
        return 0

    if args.resolve:
        scenario = ctu13.scenario_from_capture_name(args.resolve)
        if scenario is None:
            print(f"Could not resolve a scenario from {args.resolve!r}.")
            return 1
        print(f"{args.resolve} -> scenario {scenario} "
              f"({ctu13.SCENARIO_FAMILY[scenario]})")
        return 0

    out, report = ctu13.write_label_file(
        args.binetflow, args.zeek_dir, args.out,
        scenario=args.scenario, family=args.family,
        tolerance_seconds=args.tolerance, background=args.background,
    )
    print(report.summary())
    print(f"\nWrote {out}")
    family = args.family or ctu13.SCENARIO_FAMILY.get(args.scenario)
    shared = ctu13.FAMILY_SCENARIOS.get(family, [])
    if len(shared) > 1:
        print(
            f"\nNote: family '{family}' also covers scenarios {shared}. If you "
            "extract those too they must share this family label, or the "
            "family-disjoint split will not be disjoint."
        )
    # A bad alignment invalidates everything downstream, so make it exit non-zero.
    return 0 if report.match_rate >= 0.5 else 3


def cmd_split(args: argparse.Namespace) -> int:
    frame = _load_features(args.features)
    frame, manifest = S.make_family_disjoint_split(
        frame,
        n_test_families=args.n_test_families,
        seed=args.seed,
        min_flows_per_family=args.min_flows,
    )
    S.freeze_split(frame, manifest, args.out_dir, overwrite=args.overwrite)

    print(manifest.to_json())
    print()
    reports = S.check_infrastructure_leak(frame)
    print(S.format_leak_reports(reports))
    Path(args.out_dir, "leak_report.json").write_text(
        json.dumps([r.__dict__ for r in reports], indent=2)
    )
    return 0


def cmd_baselines(args: argparse.Namespace) -> int:
    frame = S.load_split(_load_features(args.features), args.split_dir)
    train = frame[frame["fold"] == "train"]
    test = frame[frame["fold"] == "test"]

    payload: dict = {"ja4": None, "ioc": {}, "skipped_ioc": False}

    ja4 = B.JA4Baseline().fit(train)
    scores = ja4.score(test)
    report = M.evaluate(
        test["label"].to_numpy(), scores, name="JA4+ baseline", families=test["family"]
    )
    payload["ja4"] = report.to_dict()
    print(report.summary())
    print()

    if args.feodo or args.threatfox:
        iocs = B.load_iocs(feodo=args.feodo, threatfox=args.threatfox)
        for lag in args.lag_days:
            ioc = B.TimeLaggedIOCBaseline(iocs, lag_days=lag)
            coverage = ioc.coverage(test)
            print(f"[lag={lag}d] " + coverage.summary())
            ioc_report = M.evaluate(
                test["label"].to_numpy(), ioc.score(test),
                name=f"IOC baseline (lag={lag}d)", families=test["family"],
            )
            print(ioc_report.summary())
            print()
            payload["ioc"][f"{lag:g}"] = {
                "coverage": coverage.to_dict(),
                "metrics": ioc_report.to_dict(),
            }
    else:
        payload["skipped_ioc"] = True
        print("No IOC feeds given (--feodo / --threatfox); skipping the IOC baseline.")
        print("That baseline is the one most likely to kill the project -- do not skip "
              "it for the real run.")

    if args.out_dir:
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "baselines.json").write_text(json.dumps(payload, indent=2, default=str))
        print(f"Wrote {out_dir / 'baselines.json'}")
    return 0


def cmd_writeup(args: argparse.Namespace) -> int:
    from . import report as R

    text = R.build_writeup(
        result_path=args.result,
        split_dir=args.split_dir,
        baselines_path=args.baselines,
    )
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text)
    print(text)
    print(f"\nWrote {out}")
    return 0


def cmd_mcfp(args: argparse.Namespace) -> int:
    from . import mcfp

    manifest = mcfp.build_manifest(
        index_html=Path(args.index).read_text(errors="replace"),
        capture_pages={p.stem: p.read_text(errors="replace")
                       for p in map(Path, args.capture_pages or [])},
        attribution_path=args.attribution,
        limit=args.limit,
    )
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    manifest.to_csv(out, index=False)
    print(mcfp.format_manifest_report(manifest))
    print(f"\nWrote {out}")
    return 0 if mcfp.manifest_is_usable(manifest) else 4


def cmd_port_audit(args: argparse.Namespace) -> int:
    from . import portaudit

    frame = _load_features(args.features)
    if args.split_dir:
        frame = S.load_split(frame, args.split_dir)
    audit = portaudit.audit_ports(frame)
    text = portaudit.format_port_audit(audit)
    print(text)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(audit.to_dict(), indent=2, default=str))
        print(f"\nWrote {out}")
    return 0


def cmd_ablate(args: argparse.Namespace) -> int:
    thresholds = Thresholds.load(args.thresholds)
    frame = S.load_split(_load_features(args.features), args.split_dir)

    manifest_path = Path(args.split_dir) / "split_manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}

    baselines = None
    baseline_path = Path(args.baselines) if args.baselines else (
        Path(args.out_dir) / "baselines.json"
    )
    if baseline_path.exists():
        baselines = json.loads(baseline_path.read_text())
    else:
        print(
            f"NOTE: {baseline_path} not found. Two GO criteria -- beating JA4+ and "
            "beating time-lagged IOC -- cannot be checked, so GO is unavailable. "
            "Run `baselines --out-dir` first."
        )

    result = run_ablation(
        frame, thresholds=thresholds, seed=args.seed, k=args.k,
        drop_port=not args.keep_port, n_resamples=args.n_resamples, manifest=manifest,
        baselines=baselines,
    )

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "ablation_result.json").write_text(result.to_json())
    report = format_report(result)
    (out_dir / "ablation_report.txt").write_text(report)
    plot = plot_ablation(result, out_dir / "ablation.png")

    print(report)
    print(f"\nWrote {out_dir/'ablation_result.json'}")
    if plot:
        print(f"Wrote {plot}")
    return 0 if result.verdict != "KILL" else 2


def cmd_selftest(args: argparse.Namespace) -> int:
    """Run the whole pipeline on synthetic data with a known correct verdict."""
    expected = {"behavioural": "GO", "ioc_only": "KILL"}[args.regime]
    print(f"Self-test regime={args.regime}, expected verdict={expected}\n")

    frame = synth.make_corpus(
        args.regime, n_benign=args.n_benign, seed=args.seed
    )
    print(
        f"Corpus: {len(frame)} flows, {int(frame.label.sum())} malicious "
        f"({frame.label.mean():.1%}). Note this is far more balanced than a real "
        "capture -- absolute PR-AUC here is meaningless, only the verdict is "
        "being tested.\n"
    )
    frame, manifest = S.make_family_disjoint_split(
        frame, n_test_families=4, seed=args.seed, min_flows_per_family=100
    )
    print(S.format_leak_reports(S.check_infrastructure_leak(frame)))
    print()

    # Compute the baselines too, so the self-test exercises every GO criterion
    # rather than only the ablation half of them.
    train = frame[frame["fold"] == "train"]
    test = frame[frame["fold"] == "test"]
    ja4 = B.JA4Baseline().fit(train)
    feed = synth.make_ioc_feed(frame, coverage=0.5, seed=args.seed)
    ioc = B.TimeLaggedIOCBaseline(feed, lag_days=0.0)
    baselines = {
        "ja4": M.evaluate(test["label"].to_numpy(), ja4.score(test),
                          name="JA4+", families=test["family"]).to_dict(),
        "ioc": {"0": {"coverage": ioc.coverage(test).to_dict(),
                      "metrics": M.evaluate(test["label"].to_numpy(), ioc.score(test),
                                            name="IOC", families=test["family"]
                                            ).to_dict()}},
        "skipped_ioc": False,
    }

    result = run_ablation(
        frame, thresholds=Thresholds(), seed=args.seed,
        n_resamples=args.n_resamples, baselines=baselines,
    )
    print(format_report(result))

    ok = result.verdict == expected
    print(f"\nSELF-TEST {'PASS' if ok else 'FAIL'}: "
          f"got {result.verdict}, expected {expected}")
    if not ok and args.regime == "ioc_only":
        print("This is the failure that matters most: the harness cannot tell an IOC "
              "matcher from a behavioural detector. Do not trust real results from it.")
    return 0 if ok else 1


# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tiresias", description=__doc__)
    parser.add_argument("--verbose", "-v", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("extract", help="Zeek logs -> feature Parquet")
    p.add_argument("--zeek-dir", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--capture", required=True)
    p.add_argument("--family", default="unknown")
    p.add_argument("--label", type=int, default=1)
    p.add_argument("--label-file", default=None)
    p.set_defaults(func=cmd_extract)

    p = sub.add_parser("ctu13-labels",
                       help="CTU-13 binetflow -> uid label file for --label-file")
    p.add_argument("--binetflow", help="path to the scenario .binetflow")
    p.add_argument("--zeek-dir", help="Zeek output dir for the same PCAP")
    p.add_argument("--out", help="label CSV to write")
    p.add_argument("--scenario", type=int, default=None,
                   help="CTU-13 scenario number (1-13); sets the family")
    p.add_argument("--family", default=None, help="override the family label")
    p.add_argument("--tolerance", type=float, default=2.0,
                   help="join window in seconds (default 2)")
    p.add_argument("--background", choices=["exclude", "benign"], default="exclude",
                   help="CTU-13 background traffic is unverified, not confirmed benign")
    p.add_argument("--scenarios", type=int, nargs="+", default=None,
                   help="just print the scenario->family grouping for these and exit")
    p.add_argument("--resolve", default=None,
                   help="resolve a capture directory name to its scenario number")
    p.set_defaults(func=cmd_ctu13_labels)

    p = sub.add_parser("split", help="Family-disjoint split + leak check")
    p.add_argument("--features", required=True, help="glob of feature files")
    p.add_argument("--out-dir", required=True)
    p.add_argument("--n-test-families", type=int, default=5)
    p.add_argument("--min-flows", type=int, default=200)
    p.add_argument("--seed", type=int, default=20260808)
    p.add_argument("--overwrite", action="store_true")
    p.set_defaults(func=cmd_split)

    p = sub.add_parser("baselines", help="JA4+ and time-lagged IOC baselines")
    p.add_argument("--features", required=True)
    p.add_argument("--split-dir", required=True)
    p.add_argument("--feodo", default=None)
    p.add_argument("--threatfox", default=None)
    p.add_argument("--lag-days", type=float, nargs="+", default=[0.0, 3.0])
    p.add_argument("--out-dir", default=None,
                   help="write baselines.json here (needed by `writeup`)")
    p.set_defaults(func=cmd_baselines)

    p = sub.add_parser("writeup", help="Assemble the week-one one-pager")
    p.add_argument("--result", required=True, help="ablation_result.json")
    p.add_argument("--split-dir", default=None)
    p.add_argument("--baselines", default=None, help="baselines.json")
    p.add_argument("--out", default="results/week1/writeup.md")
    p.set_defaults(func=cmd_writeup)

    p = sub.add_parser("mcfp", help="Build the MCFP capture manifest")
    p.add_argument("--index", required=True,
                   help="saved HTML of https://mcfp.felk.cvut.cz/publicDatasets/")
    p.add_argument("--capture-pages", nargs="*", default=None,
                   help="saved HTML of individual capture dirs, named <capture>.html")
    p.add_argument("--attribution", default=None,
                   help="JSON of hash -> MalwareBazaar response, or capture -> override")
    p.add_argument("--limit", type=int, default=None)
    p.add_argument("--out", default="data/mcfp_manifest.csv")
    p.set_defaults(func=cmd_mcfp)

    p = sub.add_parser("port-audit",
                       help="Is dst_port behaviour or infrastructure?")
    p.add_argument("--features", required=True)
    p.add_argument("--split-dir", default=None)
    p.add_argument("--out", default=None, help="write port_audit.json here")
    p.set_defaults(func=cmd_port_audit)

    p = sub.add_parser("ablate", help="THE destination-IP ablation")
    p.add_argument("--features", required=True)
    p.add_argument("--split-dir", required=True)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--thresholds", default="THRESHOLDS.md")
    p.add_argument("--baselines", default=None,
                   help="baselines.json; defaults to <out-dir>/baselines.json")
    p.add_argument("--seed", type=int, default=20260808)
    p.add_argument("--k", type=int, default=10)
    p.add_argument("--keep-port", action="store_true",
                   help="keep dst_port in the ablated arm (default: drop it; "
                        "run `port-audit` for the reasoning)")
    p.add_argument("--n-resamples", type=int, default=2000)
    p.set_defaults(func=cmd_ablate)

    p = sub.add_parser("selftest", help="End-to-end run on synthetic data")
    p.add_argument("--regime", choices=["behavioural", "ioc_only"],
                   default="behavioural")
    p.add_argument("--seed", type=int, default=20260808)
    p.add_argument("--n-resamples", type=int, default=400)
    p.add_argument("--n-benign", type=int, default=6000,
                   help="Raise once FAISS is installed for a realistic imbalance")
    p.set_defaults(func=cmd_selftest)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
