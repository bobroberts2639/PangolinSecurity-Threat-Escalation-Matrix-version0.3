"""Tests for the Phase 1 harness.

The important ones are the two verdict tests at the bottom. They check that the
runner returns KILL on a corpus where the only signal is destination identity,
and GO on one with a genuine cross-family behavioural signature. If those two
disagree with reality, the harness cannot tell an IOC matcher from a behavioural
detector, and no real result from it means anything.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from tiresias import features as F
from tiresias import metrics as M
from tiresias import split as S
from tiresias import synth
from tiresias.ablation import (
    Thresholds, extract_baseline_scores, run_ablation, skill_score,
)
from tiresias.baselines import JA4Baseline, TimeLaggedIOCBaseline
from tiresias.models import FlowEncoder, RetrievalScorer


# --------------------------------------------------------------------------
# features
# --------------------------------------------------------------------------

def test_ablated_set_contains_no_identity_features():
    available = [f.name for f in F.SCHEMA]
    ablated = F.modelling_columns(available, ablate_destination=True)
    F.assert_ablation_is_clean(ablated)
    assert "dst_ip" not in ablated.columns
    assert "sni" not in ablated.columns
    # Server-side and cert fingerprints identify the server, not the malware.
    for leaky in ("ja4s", "ja4ts", "ja4x", "cert_subject", "cert_issuer"):
        assert leaky not in ablated.columns


def test_client_and_behavioural_features_survive_ablation():
    available = [f.name for f in F.SCHEMA]
    ablated = F.modelling_columns(available, ablate_destination=True)
    for kept in ("ja4", "ja4h", "beacon_interval_cv", "byte_ratio", "duration"):
        assert kept in ablated.columns


def test_full_set_is_strictly_larger():
    available = [f.name for f in F.SCHEMA]
    full = F.modelling_columns(available, ablate_destination=False)
    ablated = F.modelling_columns(available, ablate_destination=True)
    assert set(ablated.columns) < set(full.columns)


def test_drop_port_option():
    available = [f.name for f in F.SCHEMA]
    assert "dst_port" in F.modelling_columns(
        available, ablate_destination=True, drop_port=False).columns
    assert "dst_port" not in F.modelling_columns(
        available, ablate_destination=True, drop_port=True).columns


def test_untagged_column_raises():
    with pytest.raises(ValueError, match="Untagged columns"):
        F.validate_frame(["duration", "some_new_thing_nobody_tagged"])


# --------------------------------------------------------------------------
# metrics
# --------------------------------------------------------------------------

def test_average_precision_perfect_and_random():
    y = np.array([0, 0, 1, 1])
    assert M.average_precision(y, np.array([0.1, 0.2, 0.9, 0.8])) == pytest.approx(1.0)
    # A constant scorer degenerates to the positive rate.
    assert M.average_precision(y, np.zeros(4)) == pytest.approx(0.5, abs=0.01)


def test_trivial_baseline_is_positive_rate():
    y = np.array([0] * 90 + [1] * 10)
    assert M.trivial_baseline_pr_auc(y) == pytest.approx(0.10)


def test_precision_at_fpr_respects_budget():
    rng = np.random.default_rng(0)
    y = np.array([0] * 2000 + [1] * 200)
    scores = np.concatenate([rng.normal(0, 1, 2000), rng.normal(3, 1, 200)])
    _, _, threshold = M.precision_recall_at_fpr(y, scores, 0.01)
    realised_fpr = (scores[y == 0] > threshold).mean()
    assert realised_fpr <= 0.011


def test_paired_bootstrap_detects_real_difference():
    rng = np.random.default_rng(1)
    y = np.array([0] * 1500 + [1] * 150)
    strong = np.concatenate([rng.normal(0, 1, 1500), rng.normal(3, 1, 150)])
    weak = np.concatenate([rng.normal(0, 1, 1500), rng.normal(0.3, 1, 150)])
    delta = M.paired_bootstrap_delta(y, strong, weak, n_resamples=300, seed=0)
    assert delta.delta < 0          # weak is worse
    assert delta.excludes_zero      # and detectably so


def test_paired_bootstrap_is_inconclusive_on_identical_arms():
    rng = np.random.default_rng(2)
    y = np.array([0] * 400 + [1] * 40)
    scores = np.concatenate([rng.normal(0, 1, 400), rng.normal(1.5, 1, 40)])
    delta = M.paired_bootstrap_delta(y, scores, scores.copy(), n_resamples=300, seed=0)
    assert not delta.excludes_zero
    assert delta.delta == pytest.approx(0.0, abs=1e-9)


def test_paired_bootstrap_rejects_mismatched_lengths():
    with pytest.raises(ValueError, match="identical lengths"):
        M.paired_bootstrap_delta(np.array([0, 1]), np.array([0.1, 0.2]),
                                 np.array([0.1]))


# --------------------------------------------------------------------------
# splitting
# --------------------------------------------------------------------------

def test_split_is_family_disjoint():
    frame = synth.make_corpus("behavioural", n_families=8, flows_per_family=250, n_benign=1500)
    frame, manifest = S.make_family_disjoint_split(
        frame, n_test_families=3, min_flows_per_family=100)
    train_fams = set(frame[(frame.fold == "train") & (frame.label == 1)]["family"])
    test_fams = set(frame[(frame.fold == "test") & (frame.label == 1)]["family"])
    assert train_fams & test_fams == set()
    assert set(manifest.test_families) == test_fams


def test_split_has_benign_on_both_sides():
    """Without benign test flows, false-positive rate is unmeasurable."""
    frame = synth.make_corpus("behavioural", n_families=8, flows_per_family=250, n_benign=1500)
    frame, _ = S.make_family_disjoint_split(
        frame, n_test_families=3, min_flows_per_family=100)
    for fold in ("train", "test"):
        subset = frame[frame.fold == fold]
        assert (subset.label == 0).sum() > 0, f"{fold} has no benign flows"
        assert (subset.label == 1).sum() > 0, f"{fold} has no malicious flows"


def test_split_is_deterministic_under_seed():
    frame = synth.make_corpus("behavioural", n_families=8, flows_per_family=250, n_benign=1500)
    _, a = S.make_family_disjoint_split(frame, n_test_families=3,
                                        min_flows_per_family=100, seed=7)
    _, b = S.make_family_disjoint_split(frame, n_test_families=3,
                                        min_flows_per_family=100, seed=7)
    assert a.content_hash == b.content_hash
    _, c = S.make_family_disjoint_split(frame, n_test_families=3,
                                        min_flows_per_family=100, seed=8)
    assert a.content_hash != c.content_hash or a.test_families == c.test_families


def test_split_refuses_too_few_families():
    frame = synth.make_corpus("behavioural", n_families=3, flows_per_family=250, n_benign=800)
    with pytest.raises(ValueError, match="families have"):
        S.make_family_disjoint_split(frame, n_test_families=5,
                                     min_flows_per_family=100)


def test_freeze_refuses_to_overwrite(tmp_path):
    frame = synth.make_corpus("behavioural", n_families=8, flows_per_family=250, n_benign=1500)
    frame, manifest = S.make_family_disjoint_split(
        frame, n_test_families=3, min_flows_per_family=100)
    S.freeze_split(frame, manifest, tmp_path)
    with pytest.raises(FileExistsError, match="frozen on purpose"):
        S.freeze_split(frame, manifest, tmp_path)


def test_leak_check_flags_shared_infrastructure():
    """Plant shared C2 infrastructure and confirm the check notices."""
    frame = synth.make_corpus("behavioural", n_families=8, flows_per_family=250, n_benign=1500)
    frame, manifest = S.make_family_disjoint_split(
        frame, n_test_families=3, min_flows_per_family=100)

    clean = S.check_infrastructure_leak(frame)
    assert all(r.severity == "CLEAN" for r in clean if r.key == "dst_ip")

    # Point a third of test-family flows at a training family's server.
    dirty = frame.copy()
    train_ip = dirty[(dirty.fold == "train") & (dirty.label == 1)]["dst_ip"].iloc[0]
    test_mal = dirty[(dirty.fold == "test") & (dirty.label == 1)].index
    dirty.loc[test_mal[: len(test_mal) // 3], "dst_ip"] = train_ip

    reports = {r.key: r for r in S.check_infrastructure_leak(dirty)}
    assert reports["dst_ip"].severity == "SEVERE"
    assert reports["dst_ip"].test_flow_fraction > 0.25


# --------------------------------------------------------------------------
# encoder / models
# --------------------------------------------------------------------------

def test_encoder_is_fit_on_train_only_and_handles_unseen_categories():
    frame = synth.make_corpus("behavioural", n_families=6, flows_per_family=150, n_benign=1000)
    fs = F.modelling_columns(frame.columns, ablate_destination=False)
    encoder = FlowEncoder(fs, n_buckets=32)
    train = frame.iloc[:500]
    test = frame.iloc[500:]
    encoder.fit(train)
    x_test = encoder.transform(test)     # unseen JA4 values must not explode
    assert x_test.shape[0] == len(test)
    assert np.isfinite(x_test).all()


def test_encoder_is_deterministic():
    frame = synth.make_corpus("behavioural", n_families=6, flows_per_family=150, n_benign=1000)
    fs = F.modelling_columns(frame.columns, ablate_destination=False)
    a = FlowEncoder(fs, n_buckets=32, seed=3).fit_transform(frame)
    b = FlowEncoder(fs, n_buckets=32, seed=3).fit_transform(frame)
    assert np.array_equal(a, b)


def test_retrieval_scores_malicious_higher_when_signal_exists():
    frame = synth.make_corpus("behavioural", n_families=6, flows_per_family=200, n_benign=1500)
    fs = F.modelling_columns(frame.columns, ablate_destination=True)
    encoder = FlowEncoder(fs, n_buckets=32)
    train, test = frame.iloc[:2000], frame.iloc[2000:]
    x_train = encoder.fit(train).transform(train)
    x_test = encoder.transform(test)
    scorer = RetrievalScorer(k=5).fit(x_train, train["label"].to_numpy())
    scores = scorer.score(x_test)
    y = test["label"].to_numpy()
    assert scores[y == 1].mean() > scores[y == 0].mean()


# --------------------------------------------------------------------------
# zeek extraction
# --------------------------------------------------------------------------

CONN_LOG = """#separator \\x09
#set_separator\t,
#unset_field\t-
#path\tconn
#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\torig_pkts\tresp_pkts
#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tcount\tcount
1700000000.1\tC1\t192.168.1.5\t51000\t185.10.20.30\t443\ttcp\tssl\t2.5\t900\t1200\tSF\t8\t10
1700000300.1\tC2\t192.168.1.5\t51001\t185.10.20.30\t443\ttcp\tssl\t2.4\t880\t1150\tSF\t8\t9
1700000600.1\tC3\t192.168.1.5\t51002\t185.10.20.30\t443\ttcp\tssl\t-\t-\t-\tS0\t1\t0
1700000900.1\tC4\t192.168.1.6\t52000\t93.44.55.66\t80\ttcp\thttp\t40.2\t500\t90000\tSF\t12\t80
"""

SSL_LOG = """#separator \\x09
#fields\tts\tuid\tserver_name\tja4\tja4s
#types\ttime\tstring\tstring\tstring\tstring
1700000000.1\tC1\tcdn.example.net\tt13d1516h2_8daaf6152771_b0da82dd1658\ts1234
1700000300.1\tC2\tcdn.example.net\tt13d1516h2_8daaf6152771_b0da82dd1658\ts1234
"""


def _write_zeek(tmp_path):
    (tmp_path / "conn.log").write_text(CONN_LOG)
    (tmp_path / "ssl.log").write_text(SSL_LOG)
    return tmp_path


def test_zeek_extract_matches_schema_and_joins_ssl(tmp_path):
    from tiresias import zeek_extract as Z

    frame = Z.extract(_write_zeek(tmp_path), capture="c", family="neris", label=1)
    assert list(frame.columns) == [f.name for f in F.SCHEMA]
    assert len(frame) == 4
    # ssl.log joined on uid
    row = frame[frame.uid == "C1"].iloc[0]
    assert row["sni"] == "cdn.example.net"
    assert row["ja4_a"] == "t13d1516h2"        # JA4 split into parts
    assert row["dst_ip_24"] == "185.10.20"


def test_zeek_extract_handles_unset_fields(tmp_path):
    """Zeek writes '-' for unset numerics; those must not become NaN in features."""
    from tiresias import zeek_extract as Z

    frame = Z.extract(_write_zeek(tmp_path), capture="c", family="neris", label=1)
    row = frame[frame.uid == "C3"].iloc[0]
    assert row["duration"] == 0.0
    assert row["orig_bytes"] == 0.0
    assert np.isfinite(row["byte_ratio"])


def test_zeek_extract_computes_beaconing(tmp_path):
    """Three connections 300s apart is perfectly regular: CV should be ~0."""
    from tiresias import zeek_extract as Z

    frame = Z.extract(_write_zeek(tmp_path), capture="c", family="neris", label=1)
    beacon = frame[frame.uid == "C1"].iloc[0]
    assert beacon["beacon_count"] == 3
    assert beacon["beacon_interval_mean"] == pytest.approx(300.0)
    assert beacon["beacon_interval_cv"] == pytest.approx(0.0, abs=1e-6)


# --------------------------------------------------------------------------
# CTU-13 adapter
# --------------------------------------------------------------------------

BINETFLOW = """StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes,Label
2023/11/14 22:13:20.100000,2.5,tcp,192.168.1.5,51000,   ->,185.10.20.30,443,FSPA,0,0,18,2100,900,flow=From-Botnet-V42-TCP-Established
2023/11/14 22:18:20.100000,2.4,tcp,192.168.1.5,51001,   ->,185.10.20.30,443,FSPA,0,0,17,2030,880,flow=From-Botnet-V42-TCP-Established
2023/11/14 22:23:20.100000,0.0,tcp,192.168.1.5,51002,   ->,185.10.20.30,443,S_,0,0,1,60,60,flow=From-Botnet-V42-TCP-Attempt
2023/11/14 22:28:20.100000,40.2,tcp,192.168.1.6,52000,   ->,93.44.55.66,80,FSPA,0,0,92,90500,500,flow=From-Normal-V42-Jist-CVUT
"""


def _write_ctu(tmp_path, shift_hours: float = 0.0):
    frame = pd.read_csv(__import__("io").StringIO(BINETFLOW))
    if shift_hours:
        stamps = pd.to_datetime(frame["StartTime"]) + pd.Timedelta(hours=shift_hours)
        frame["StartTime"] = stamps.dt.strftime("%Y/%m/%d %H:%M:%S.%f")
    path = tmp_path / "capture.binetflow"
    frame.to_csv(path, index=False)
    _write_zeek(tmp_path)
    return path


def test_ctu13_scenario_family_collisions_are_reported():
    """Scenarios 1, 2 and 9 are all Neris — the trap this check exists for."""
    from tiresias import ctu13

    text = ctu13.check_family_collisions([1, 2, 9, 7])
    assert "SAME FAMILY" in text
    assert ctu13.SCENARIO_FAMILY[1] == ctu13.SCENARIO_FAMILY[9] == "neris"
    assert ctu13.FAMILY_SCENARIOS["neris"] == [1, 2, 9]
    # A single-scenario family must not be flagged.
    assert "SAME FAMILY" not in ctu13.check_family_collisions([7, 8])


def test_ctu13_capture_number_is_not_the_scenario_number():
    """Botnet-42 is scenario 1, not scenario 42.

    Confirmed against the Stratosphere CTU-13 page, which lists the thirteen
    scenarios as capture directories 42..54. Inferring the scenario from a
    trailing number in the directory name -- the obvious approach -- silently
    attaches the wrong family to an entire capture.
    """
    from tiresias import ctu13

    assert ctu13.SCENARIO_CAPTURE[1] == 42
    assert ctu13.SCENARIO_CAPTURE[13] == 54
    assert ctu13.scenario_from_capture_name("CTU-Malware-Capture-Botnet-42") == 1
    assert ctu13.scenario_from_capture_name("CTU-Malware-Capture-Botnet-50") == 9
    assert ctu13.scenario_from_capture_name("CTU-Malware-Capture-Botnet-54") == 13
    # Scenario 9 and scenario 1 are both Neris, via different capture dirs.
    assert (ctu13.SCENARIO_FAMILY[ctu13.CAPTURE_SCENARIO[42]]
            == ctu13.SCENARIO_FAMILY[ctu13.CAPTURE_SCENARIO[50]] == "neris")
    # Directories you named yourself still resolve.
    assert ctu13.scenario_from_capture_name("ctu13-01") == 1
    # Nonsense resolves to None rather than a wrong guess.
    assert ctu13.scenario_from_capture_name("CTU-Malware-Capture-Botnet-99") is None
    assert ctu13.scenario_from_capture_name("no-numbers-here") is None


def test_ctu13_rejects_binary_argus(tmp_path):
    """The per-capture dirs ship .biargus (binary), not CSV .binetflow."""
    from tiresias import ctu13

    path = tmp_path / "capture.biargus"
    path.write_bytes(b"\x00\x01binary argus data")
    with pytest.raises(ValueError, match="binary Argus data"):
        ctu13.load_binetflow(path)


def test_ctu13_labels_align_and_classify(tmp_path):
    from tiresias import ctu13

    path = _write_ctu(tmp_path)
    labels, report = ctu13.align_to_zeek(
        ctu13.load_binetflow(path), tmp_path, scenario=1
    )
    assert report.match_rate == pytest.approx(1.0)
    assert report.botnet == 3 and report.normal == 1
    assert set(labels[labels.label == 1]["family"]) == {"neris"}
    assert set(labels[labels.label == 0]["family"]) == {"benign"}


def test_ctu13_recovers_timezone_offset(tmp_path):
    """A naive-local vs UTC mismatch must not silently zero the match rate."""
    from tiresias import ctu13

    path = _write_ctu(tmp_path, shift_hours=2.0)   # CEST, as CTU-13 actually is
    _, report = ctu13.align_to_zeek(
        ctu13.load_binetflow(path), tmp_path, scenario=1
    )
    assert report.match_rate == pytest.approx(1.0)
    assert report.tz_offset_applied_hours == pytest.approx(2.0, abs=0.01)


def test_ctu13_background_is_excluded_by_default(tmp_path):
    """Background traffic is unverified, not confirmed benign."""
    from tiresias import ctu13

    extra = BINETFLOW + (
        "2023/11/14 22:33:20.100000,1.0,tcp,192.168.1.7,53000,   ->,"
        "8.8.8.8,53,CON,0,0,2,120,60,flow=Background-UDP-Established\n"
    )
    path = tmp_path / "capture.binetflow"
    path.write_text(extra)
    frame = ctu13.load_binetflow(path)
    assert (frame["ctu_class"] == "background").sum() == 1

    labels, _ = ctu13.align_to_zeek(frame, _write_zeek(tmp_path), scenario=1)
    assert len(labels) == 4          # background dropped

    kept, _ = ctu13.align_to_zeek(
        frame, tmp_path, scenario=1, background="benign"
    )
    assert len(kept) >= len(labels)  # available, but recorded


def test_ctu13_rejects_non_binetflow(tmp_path):
    from tiresias import ctu13

    path = tmp_path / "wrong.csv"
    path.write_text("a,b,c\n1,2,3\n")
    with pytest.raises(ValueError, match="does not look like a CTU-13 binetflow"):
        ctu13.load_binetflow(path)


# --------------------------------------------------------------------------
# baselines
# --------------------------------------------------------------------------

def test_ja4_baseline_excludes_fingerprints_common_in_benign():
    train = pd.DataFrame(
        {
            "label": [1] * 10 + [0] * 1000,
            "ja4": ["shared_fp"] * 10 + ["shared_fp"] * 500 + ["benign_fp"] * 500,
        }
    )
    baseline = JA4Baseline(keys=("ja4",), min_support=3,
                           max_benign_rate=0.001).fit(train)
    assert "shared_fp" not in baseline.known_bad["ja4"]
    assert baseline.excluded_shared["ja4"] == 1


def test_time_lagged_ioc_is_never_more_generous_than_naive():
    """The lagged baseline must not 'see the future' — it can only match less."""
    frame = synth.make_corpus("behavioural", n_families=6, flows_per_family=200, n_benign=1500)
    feed = synth.make_ioc_feed(frame, coverage=0.6)
    coverage = TimeLaggedIOCBaseline(feed, lag_days=0.0).coverage(frame)
    assert coverage.n_matched <= coverage.matched_without_lag
    assert coverage.coverage <= coverage.coverage_without_lag


def test_longer_lag_reduces_coverage():
    frame = synth.make_corpus("behavioural", n_families=6, flows_per_family=200, n_benign=1500)
    feed = synth.make_ioc_feed(frame, coverage=0.6)
    zero = TimeLaggedIOCBaseline(feed, lag_days=0.0).coverage(frame).coverage
    long = TimeLaggedIOCBaseline(feed, lag_days=90.0).coverage(frame).coverage
    assert long <= zero


# --------------------------------------------------------------------------
# MCFP manifest
# --------------------------------------------------------------------------

INDEX_HTML = """<html><body>
<a href="?C=N;O=D">Name</a>
<a href="/publicDatasets/">Parent Directory</a>
<a href="CTU-Malware-Capture-Botnet-45/">CTU-Malware-Capture-Botnet-45/</a>
<a href="CTU-Malware-Capture-Botnet-46/">CTU-Malware-Capture-Botnet-46/</a>
<a href="CTU-Malware-Capture-Botnet-47-Emotet/">CTU-Malware-Capture-Botnet-47-Emotet/</a>
<a href="CTU-Mixed-Capture-1/">CTU-Mixed-Capture-1/</a>
<a href="readme.txt">readme.txt</a>
</body></html>"""

CAPTURE_HTML = """<html><body>
<a href="2015-03-09_capture.pcap">2015-03-09_capture.pcap</a>
<a href="capture.binetflow">capture.binetflow</a>
<a href="README.md">README.md</a>
Sample: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
</body></html>"""


def test_mcfp_index_parsing_ignores_sort_links_and_files():
    from tiresias import mcfp

    names = mcfp.parse_index(INDEX_HTML)
    assert "CTU-Malware-Capture-Botnet-45" in names
    assert "CTU-Mixed-Capture-1" in names
    assert not any("?" in n for n in names)
    assert "readme.txt" not in names


def test_mcfp_capture_page_buckets_files():
    from tiresias import mcfp

    buckets = mcfp.parse_capture_page(CAPTURE_HTML)
    assert buckets["pcap"] == ["2015-03-09_capture.pcap"]
    assert buckets["binetflow"] == ["capture.binetflow"]


def test_mcfp_extracts_strongest_hash():
    from tiresias import mcfp

    hashes = mcfp.extract_hashes(CAPTURE_HTML)
    assert len(hashes["sha256"]) == 64


def test_mcfp_malwarebazaar_signature_parsing():
    from tiresias import mcfp

    ok = {"query_status": "ok", "data": [{"signature": "Emotet"}]}
    assert mcfp.family_from_malwarebazaar(ok) == "emotet"
    # signature is frequently null -- must not become the string "None"
    assert mcfp.family_from_malwarebazaar(
        {"query_status": "ok", "data": [{"signature": None}]}) is None
    assert mcfp.family_from_malwarebazaar(
        {"query_status": "hash_not_found", "data": []}) is None
    assert mcfp.family_from_malwarebazaar(None) is None


def test_mcfp_unattributed_captures_are_excluded_not_labelled_unknown():
    """The trap: a shared 'unknown' label would become one giant fake family."""
    from tiresias import mcfp

    manifest = mcfp.build_manifest(INDEX_HTML)
    unattributed = manifest[manifest["family"] == ""]
    assert len(unattributed) > 0
    assert not unattributed["usable"].any()
    assert "unknown" not in set(manifest["family"])
    text = mcfp.format_manifest_report(manifest)
    assert "EXCLUDED" in text and "ONE family" in text


def test_mcfp_attribution_precedence():
    from tiresias import mcfp

    digest = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    pages = {"CTU-Malware-Capture-Botnet-45": CAPTURE_HTML}

    # MalwareBazaar by hash beats the capture name
    attribution = {digest: {"query_status": "ok", "data": [{"signature": "TrickBot"}]}}
    manifest = mcfp.build_manifest(
        INDEX_HTML, capture_pages=pages,
        attribution_path=_json_file(attribution),
    )
    row = manifest[manifest.capture == "CTU-Malware-Capture-Botnet-45"].iloc[0]
    assert row["family"] == "trickbot"
    assert row["family_source"].startswith("malwarebazaar")

    # An explicit override beats everything
    attribution["CTU-Malware-Capture-Botnet-45"] = {"family": "Dridex"}
    manifest = mcfp.build_manifest(
        INDEX_HTML, capture_pages=pages,
        attribution_path=_json_file(attribution),
    )
    row = manifest[manifest.capture == "CTU-Malware-Capture-Botnet-45"].iloc[0]
    assert row["family"] == "dridex" and row["family_source"] == "override"


def test_mcfp_family_from_capture_name_is_marked_weak():
    from tiresias import mcfp

    manifest = mcfp.build_manifest(INDEX_HTML)
    row = manifest[manifest.capture.str.contains("Emotet")].iloc[0]
    assert row["family"] == "emotet"
    assert row["family_source"] == "capture-name"
    assert "weakest source" in mcfp.format_manifest_report(manifest)


def test_mcfp_refuses_manifest_with_too_few_families():
    from tiresias import mcfp

    manifest = mcfp.build_manifest(INDEX_HTML)
    assert not mcfp.manifest_is_usable(manifest)
    assert "NOT USABLE" in mcfp.format_manifest_report(manifest)


def _json_file(payload) -> str:
    import json as _json
    import tempfile

    path = Path(tempfile.mkdtemp()) / "attribution.json"
    path.write_text(_json.dumps(payload))
    return str(path)


# --------------------------------------------------------------------------
# dst_port audit
# --------------------------------------------------------------------------

def _port_frame(family_specific: bool) -> pd.DataFrame:
    """Corpus where port either is or is not a family fingerprint."""
    rows = []
    for i, family in enumerate(["a", "b", "c"]):
        for n in range(200):
            port = str(9000 + i) if family_specific else ("443" if n % 2 else "80")
            rows.append({"family": family, "label": 1, "dst_port": port})
    for n in range(600):
        rows.append({"family": "benign", "label": 0,
                     "dst_port": "443" if n % 2 else "80"})
    return pd.DataFrame(rows)


def test_port_audit_detects_family_specific_ports():
    from tiresias import portaudit

    audit = portaudit.audit_ports(_port_frame(family_specific=True))
    assert audit.mean_top_share == pytest.approx(1.0)
    assert audit.port_family_nmi > 0.9        # port perfectly predicts family
    assert audit.shared_with_benign_share == pytest.approx(0.0)
    assert audit.recommendation == "DROP"
    assert any("family fingerprint" in r for r in audit.rationale)


def test_port_audit_still_recommends_drop_when_ports_look_behavioural():
    """The indicator-format argument holds even when the corpus is ambiguous."""
    from tiresias import portaudit

    audit = portaudit.audit_ports(_port_frame(family_specific=False))
    assert audit.port_family_nmi < 0.1        # port says nothing about family
    assert audit.shared_with_benign_share == pytest.approx(1.0)
    assert audit.recommendation == "DROP"
    assert any("ip:port" in r for r in audit.rationale)


def test_port_audit_needs_malicious_flows():
    from tiresias import portaudit

    frame = pd.DataFrame({"family": ["benign"], "label": [0], "dst_port": ["443"]})
    with pytest.raises(ValueError, match="No malicious flows"):
        portaudit.audit_ports(frame)


def test_ablation_drops_port_by_default():
    """The default arm must not contain dst_port."""
    from tiresias import features as FF

    frame = synth.make_corpus("behavioural", n_families=6, flows_per_family=100,
                              n_benign=500)
    frame, _ = S.make_family_disjoint_split(
        frame, n_test_families=3, min_flows_per_family=50)
    result = run_ablation(
        frame, thresholds=Thresholds(), n_resamples=50, n_buckets=8,
        baselines=_weak_baselines(),
    )
    assert "dst_port dropped" in result.ablated.feature_set
    assert "dst_port" in result.full.feature_set


# --------------------------------------------------------------------------
# writeup
# --------------------------------------------------------------------------

def test_writeup_transcribes_numbers_and_flags_uncommitted_thresholds(tmp_path):
    from tiresias import report
    from tiresias.ablation import (
    Thresholds, extract_baseline_scores, run_ablation, skill_score,
)

    frame = synth.make_corpus("behavioural", n_families=8, flows_per_family=250,
                              n_benign=1500)
    frame, manifest = S.make_family_disjoint_split(
        frame, n_test_families=4, min_flows_per_family=100)
    result = run_ablation(frame, thresholds=Thresholds(), n_resamples=100,
                          n_buckets=16)

    (tmp_path / "ablation_result.json").write_text(result.to_json())
    S.freeze_split(frame, manifest, tmp_path)

    text = report.build_writeup(
        tmp_path / "ablation_result.json", split_dir=tmp_path
    )
    assert result.verdict in text
    assert f"{result.ablated.retrieval['pr_auc']:.4f}" in text
    # Built-in defaults are not a committed pre-registration; say so loudly.
    assert "built-in default thresholds" in text.lower()
    # And it must not invent the interpretation.
    assert "write this yourself" in text.lower()
    assert "What would change my mind" in text


def test_writeup_flags_missing_ioc_baseline(tmp_path):
    from tiresias import report
    from tiresias.ablation import (
    Thresholds, extract_baseline_scores, run_ablation, skill_score,
)

    frame = synth.make_corpus("behavioural", n_families=8, flows_per_family=250,
                              n_benign=1500)
    frame, _ = S.make_family_disjoint_split(
        frame, n_test_families=4, min_flows_per_family=100)
    result = run_ablation(frame, thresholds=Thresholds(), n_resamples=100,
                          n_buckets=16)
    (tmp_path / "r.json").write_text(result.to_json())
    (tmp_path / "b.json").write_text(
        '{"ja4": {"pr_auc": 0.5}, "ioc": {}, "skipped_ioc": true}'
    )

    text = report.build_writeup(tmp_path / "r.json",
                                baselines_path=tmp_path / "b.json")
    assert "NOT RUN" in text


def test_writeup_requires_an_ablation_result(tmp_path):
    from tiresias import report

    with pytest.raises(FileNotFoundError, match="Run `ablate` first"):
        report.build_writeup(tmp_path / "nope.json")


# --------------------------------------------------------------------------
# THE ONES THAT MATTER
# --------------------------------------------------------------------------

def _weak_baselines(pr_auc: float = 0.0) -> dict:
    """Baselines a real detector should clear comfortably."""
    return {
        "ja4": {"pr_auc": pr_auc},
        "ioc": {"0": {"coverage": {}, "metrics": {"pr_auc": pr_auc}}},
        "skipped_ioc": False,
    }


_SENTINEL = object()


def _run(regime: str, seed: int = 20260808, baselines=_SENTINEL):
    # Deliberately small: these tests exercise the *verdict logic*, and the
    # planted signal is strong enough that a big corpus would only cost runtime.
    # The benign:malicious RATIO matters more than corpus size. At a
    # near-balanced corpus the trivial baseline is high, the skill floor stops
    # discriminating, and the ioc_only fixture gets killed by the family
    # criterion instead of the collapse criterion it exists to exercise.
    # 3000 benign against ~960 malicious keeps the intended path live and the
    # suite fast.
    frame = synth.make_corpus(
        regime, n_families=8, flows_per_family=120, n_benign=3000, seed=seed
    )
    frame, _ = S.make_family_disjoint_split(
        frame, n_test_families=4, min_flows_per_family=60, seed=seed)
    if baselines is _SENTINEL:
        baselines = _weak_baselines()
    return run_ablation(
        frame, thresholds=Thresholds(), seed=seed, n_resamples=150, n_buckets=16,
        baselines=baselines,
    )


def test_ioc_only_corpus_returns_kill():
    """The single most important test in the repo.

    On a corpus where malicious flows are behaviourally identical to benign ones
    and differ only in which server they contact, stripping destination identity
    MUST collapse performance. If this returns GO, the harness cannot detect the
    exact failure mode the ablation exists to catch.
    """
    result = _run("ioc_only")
    assert result.verdict == "KILL", (
        f"Expected KILL on an IOC-only corpus, got {result.verdict}. "
        f"ablated PR-AUC={result.ablated.retrieval['pr_auc']:.4f} "
        f"trivial={result.trivial_pr_auc:.4f}"
    )
    assert any("IOC matcher" in r for r in result.rationale)


def test_behavioural_corpus_survives_ablation():
    """A genuine cross-family behavioural signature should survive."""
    result = _run("behavioural")
    assert result.verdict in {"GO", "CONTINUE-WITH-CONSTRAINTS"}, (
        f"Expected the behavioural signature to survive, got {result.verdict}"
    )
    assert result.ablated.retrieval["pr_auc"] > result.trivial_pr_auc + 0.05


def test_go_is_unavailable_without_baselines():
    """Two GO criteria cannot be checked, so the runner must not issue GO."""
    result = _run("behavioural", baselines=None)
    assert result.verdict == "INCONCLUSIVE"
    assert any("could not be checked" in r for r in result.rationale)


def test_losing_to_a_baseline_is_a_kill():
    """A detector that loses to a free JA4+ matcher is not a result."""
    strong = _weak_baselines(pr_auc=0.999)
    result = _run("behavioural", baselines=strong)
    assert result.verdict == "KILL"
    assert any("does not beat" in r for r in result.rationale)


def test_baseline_gate_uses_the_strongest_ioc_lag():
    """Beating only the weakest setting of a baseline is not beating it."""
    payload = {
        "ja4": {"pr_auc": 0.10},
        "ioc": {
            "0": {"metrics": {"pr_auc": 0.90}},
            "3": {"metrics": {"pr_auc": 0.20}},
        },
    }
    scores = extract_baseline_scores(payload)
    assert scores["JA4+"] == pytest.approx(0.10)
    assert max(v for k, v in scores.items() if "IOC" in k) == pytest.approx(0.90)


def test_skill_score_is_scale_free():
    """The property an absolute margin over trivial does not have."""
    # Same skill at wildly different class balances.
    assert skill_score(0.109, 0.01) == pytest.approx(0.10, abs=0.005)
    assert skill_score(0.654, 0.615) == pytest.approx(0.10, abs=0.005)
    # Trivial performance scores zero; perfect scores one.
    assert skill_score(0.3, 0.3) == pytest.approx(0.0)
    assert skill_score(1.0, 0.3) == pytest.approx(1.0)
    # Degenerate all-positive fold must not divide by zero.
    assert skill_score(1.0, 1.0) == 0.0


def test_ablation_arms_use_different_feature_counts():
    result = _run("behavioural")
    assert result.ablated.n_features < result.full.n_features


def test_ablation_is_reproducible():
    a = _run("behavioural", seed=42)
    b = _run("behavioural", seed=42)
    assert a.ablated.retrieval["pr_auc"] == pytest.approx(
        b.ablated.retrieval["pr_auc"], abs=1e-12)
    assert a.verdict == b.verdict
