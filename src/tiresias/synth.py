"""Synthetic corpora with *known* ground truth about the ablation.

This exists so the harness can be validated before CTU-13 finishes downloading.
It is a test fixture, never evidence.

Two regimes, and the point is that we know the right answer in advance:

``behavioural``
    Malicious flows carry a beaconing/timing signature shared across families,
    plus family-specific destination infrastructure. Stripping destination
    identity should cost relatively little -> the runner should return GO.

``ioc_only``
    Malicious flows are statistically identical to benign traffic in every
    behavioural dimension. The *only* thing distinguishing them is which server
    they talk to, and each family uses its own servers. Stripping destination
    identity must collapse performance -> the runner should return KILL.

If the runner returns GO on ``ioc_only``, the harness is broken in exactly the
way that matters most, and no real result from it should be trusted.

Known limitation
----------------
The default class balance here is far friendlier than reality -- roughly 10-50%
malicious depending on parameters, against something nearer 0.1-1% on a real
capture. That is a deliberate runtime compromise so the fixture runs in seconds
on a bare interpreter. It means the *absolute* PR-AUC numbers from a self-test
are meaningless and only the verdict logic is being exercised. Raise ``n_benign``
substantially once FAISS is installed if you want the fixture to behave like a
real corpus.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from . import features as F

BENIGN_FAMILIES = ("benign",)


def _ja4(rng: np.random.Generator, prefix: str) -> str:
    return f"{prefix}{rng.integers(0, 999):03d}_{rng.integers(0, 9999):04d}_{rng.integers(0, 9999):04d}"


def make_corpus(
    regime: str = "behavioural",
    *,
    n_families: int = 10,
    flows_per_family: int = 600,
    n_benign: int = 6000,
    n_benign_captures: int = 8,
    seed: int = 20260808,
) -> pd.DataFrame:
    """Generate a labelled flow table matching `features.SCHEMA`."""
    if regime not in {"behavioural", "ioc_only"}:
        raise ValueError(f"Unknown regime {regime!r}")
    rng = np.random.default_rng(seed)
    rows: list[dict] = []

    base_ts = 1_700_000_000.0

    # ---------------- benign ------------------------------------------
    for i in range(n_benign):
        capture = f"benign-cap-{i % n_benign_captures:02d}"
        duration = float(abs(rng.lognormal(1.0, 1.2)))
        orig = float(abs(rng.lognormal(6.0, 1.5)))
        resp = float(abs(rng.lognormal(7.5, 1.6)))
        rows.append(
            _row(
                rng, ts=base_ts + rng.uniform(0, 86400 * 30),
                family="benign", label=0, capture=capture,
                dst_ip=f"93.{rng.integers(0,256)}.{rng.integers(0,256)}.{rng.integers(1,255)}",
                duration=duration, orig_bytes=orig, resp_bytes=resp,
                beacon_cv=float(rng.uniform(0.25, 2.5)),  # irregular: human-driven
                beacon_interval=float(rng.uniform(30, 4000)),
                ja4_prefix="t13d",
            )
        )

    # ---------------- malicious ---------------------------------------
    for fam_idx in range(n_families):
        family = f"family-{fam_idx:02d}"
        # Each family gets its own /24 -- disjoint infrastructure, so the
        # destination features are perfectly family-specific and therefore
        # useless across a family-disjoint split unless the model memorises.
        octet_b, octet_c = 10 + fam_idx, 20 + fam_idx * 7
        fam_rng = np.random.default_rng(seed + 1000 + fam_idx)
        fam_ja4 = _ja4(fam_rng, "t13d")

        for _ in range(flows_per_family):
            if regime == "behavioural":
                # Shared cross-family signature: regular beaconing, small
                # symmetric payloads, short connections.
                #
                # The distributions deliberately OVERLAP the benign ones. An
                # earlier version made these perfectly separable, which drove
                # PR-AUC to 1.000 and made the fixture useless -- a pipeline bug
                # that costs a few points of precision would have passed
                # unnoticed. A fixture should be hard enough to fail.
                if rng.random() < 0.25:
                    # A quarter of malicious flows look ordinary -- real malware
                    # does plenty of unremarkable-looking things.
                    duration = float(abs(rng.lognormal(1.0, 1.2)))
                    orig = float(abs(rng.lognormal(6.0, 1.5)))
                    resp = float(abs(rng.lognormal(7.5, 1.6)))
                    beacon_cv = float(rng.uniform(0.3, 2.0))
                    beacon_interval = float(rng.uniform(30, 4000))
                else:
                    duration = float(abs(rng.lognormal(0.7, 0.9)))
                    orig = float(abs(rng.lognormal(6.6, 0.9)))
                    resp = float(abs(rng.lognormal(6.9, 1.0)))
                    beacon_cv = float(abs(rng.normal(0.30, 0.22)))
                    beacon_interval = float(abs(rng.normal(300, 90)))
            else:
                # ioc_only: draw behaviour from the benign distribution, so
                # nothing but the destination distinguishes these flows.
                duration = float(abs(rng.lognormal(1.0, 1.2)))
                orig = float(abs(rng.lognormal(6.0, 1.5)))
                resp = float(abs(rng.lognormal(7.5, 1.6)))
                beacon_cv = float(rng.uniform(0.6, 2.5))
                beacon_interval = float(rng.uniform(30, 4000))

            rows.append(
                _row(
                    rng, ts=base_ts + rng.uniform(0, 86400 * 30),
                    family=family, label=1, capture=f"{family}-cap",
                    dst_ip=f"185.{octet_b}.{octet_c}.{rng.integers(1, 255)}",
                    duration=duration, orig_bytes=orig, resp_bytes=resp,
                    beacon_cv=beacon_cv, beacon_interval=beacon_interval,
                    ja4_prefix="t13d",
                    # In ioc_only the client fingerprint must not give the game
                    # away either, so it is drawn from the benign pool.
                    ja4_fixed=fam_ja4 if regime == "behavioural" else None,
                )
            )

    frame = pd.DataFrame(rows)
    for feature in F.SCHEMA:
        if feature.name not in frame.columns:
            frame[feature.name] = np.nan
    frame = frame[[f.name for f in F.SCHEMA]]
    F.validate_frame(frame.columns)
    return frame.sample(frac=1.0, random_state=seed).reset_index(drop=True)


def _row(
    rng: np.random.Generator,
    *,
    ts: float,
    family: str,
    label: int,
    capture: str,
    dst_ip: str,
    duration: float,
    orig_bytes: float,
    resp_bytes: float,
    beacon_cv: float,
    beacon_interval: float,
    ja4_prefix: str,
    ja4_fixed: str | None = None,
) -> dict:
    orig_pkts = max(1.0, round(orig_bytes / max(rng.normal(700, 120), 60)))
    resp_pkts = max(1.0, round(resp_bytes / max(rng.normal(900, 150), 60)))
    total_b = orig_bytes + resp_bytes
    total_p = orig_pkts + resp_pkts
    safe_dur = max(duration, 1e-3)
    parts = dst_ip.split(".")
    hour = int((ts // 3600) % 24)
    ja4 = ja4_fixed or _ja4(rng, ja4_prefix)
    a, b, c = (ja4.split("_") + ["", "", ""])[:3]

    return {
        "uid": f"C{rng.integers(0, 2**62):016x}",
        "ts": ts,
        "family": family,
        "label": label,
        "capture": capture,
        "src_ip": f"192.168.{rng.integers(0, 8)}.{rng.integers(2, 250)}",
        "dst_ip": dst_ip,
        "dst_ip_24": ".".join(parts[:3]),
        "dst_ip_16": ".".join(parts[:2]),
        "dst_asn": f"AS{abs(hash(parts[0] + parts[1])) % 60000}",
        "dst_country": ["US", "NL", "RU", "DE", "CN"][abs(hash(parts[1])) % 5],
        "sni": f"host-{abs(hash(dst_ip)) % 100000}.example",
        "http_host": np.nan,
        "dns_name": np.nan,
        "rdns": np.nan,
        "ja4s": f"s{abs(hash(dst_ip)) % 9999:04d}",
        "ja4ts": np.nan,
        "ja4x": np.nan,
        "cert_subject": np.nan,
        "cert_issuer": np.nan,
        "dst_port": str(int(rng.choice([443, 443, 443, 80, 8080, 8443]))),
        "ja4": ja4,
        "ja4_a": a, "ja4_b": b, "ja4_c": c,
        "ja4h": np.nan,
        "ja4t": np.nan,
        "duration": duration,
        "orig_bytes": orig_bytes,
        "resp_bytes": resp_bytes,
        "orig_pkts": float(orig_pkts),
        "resp_pkts": float(resp_pkts),
        "byte_ratio": orig_bytes / total_b if total_b else 0.5,
        "pkt_ratio": orig_pkts / total_p if total_p else 0.5,
        "mean_pkt_size_orig": orig_bytes / orig_pkts,
        "mean_pkt_size_resp": resp_bytes / resp_pkts,
        "bytes_per_sec": total_b / safe_dur,
        "pkts_per_sec": total_p / safe_dur,
        "log_duration": float(np.log1p(duration)),
        "log_total_bytes": float(np.log1p(total_b)),
        "beacon_count": float(rng.integers(3, 60)),
        "beacon_interval_mean": beacon_interval,
        "beacon_interval_cv": beacon_cv,
        "beacon_interval_mad": beacon_cv * float(rng.uniform(0.6, 1.0)),
        "session_span": beacon_interval * float(rng.integers(3, 60)),
        "session_fanout": float(rng.integers(1, 30)),
        "hour_of_day": float(hour),
        "hour_sin": float(np.sin(2 * np.pi * hour / 24)),
        "hour_cos": float(np.cos(2 * np.pi * hour / 24)),
        "proto": "tcp",
        "service": "ssl",
        "conn_state": str(rng.choice(["SF", "S1", "RSTO", "OTH"])),
    }


def make_ioc_feed(frame: pd.DataFrame, *, coverage: float = 0.4,
                  seed: int = 20260808) -> pd.DataFrame:
    """A synthetic IOC feed covering a fraction of malicious destinations.

    Half the IOCs are given a first_seen *after* the flows that hit them, which
    is what makes the time-lagged baseline meaningfully different from the naive
    one -- and is the realistic case.
    """
    rng = np.random.default_rng(seed)
    mal = frame[frame["label"] == 1]
    ips = mal["dst_ip"].dropna().unique()
    chosen = rng.choice(ips, size=max(1, int(len(ips) * coverage)), replace=False)

    records = []
    for ip in chosen:
        flow_times = mal.loc[mal["dst_ip"] == ip, "ts"]
        earliest = float(flow_times.min())
        if rng.random() < 0.5:
            first_seen = earliest - rng.uniform(86400, 86400 * 30)   # known in advance
        else:
            first_seen = earliest + rng.uniform(86400, 86400 * 60)   # discovered later
        records.append(
            {
                "ioc": ip,
                "type": "ip",
                "first_seen": pd.to_datetime(first_seen, unit="s", utc=True),
                "family": "synthetic",
            }
        )
    return pd.DataFrame(records)
