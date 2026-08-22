"""CTU-13 `.binetflow` -> feature table, with sequestration applied at ingest.

Why this exists alongside `zeek_extract`: the runbook's featurisation (§3a) wants
duration, byte/packet counts each direction, timing and periodicity, port and
protocol. CTU-13's bidirectional NetFlow carries all of that *and* the manual
labels, so the mechanism test can start without waiting on Zeek. What it does
NOT carry is JA4 -- so the JA4+ baseline, which §3c calls the primary bar,
requires the Zeek path. The harness will refuse to issue a pass verdict without
it, which is correct.

Three policies encoded here, all from the runbook:

**Background is excluded** (§ CTU-13 has three label classes). It is unverified
traffic, not confirmed-clean traffic; counting it as benign inflates the negative
class and flatters the false-positive rate. It is ~97% of CTU-13, so excluding it
also makes the corpus tractable.

**Sequestration happens at ingest** (§2, Arp et al. leakage discipline): a fixed
fraction of flows is sealed by a deterministic hash and written to a separate
file that the modelling path never reads. Week 4 is one run against it.

**Session statistics are computed over each host's full traffic**, including the
background flows that are then dropped. Computing beaconing regularity or
fan-out only over retained flows would distort both -- an infected host's
fan-out is a property of everything it did, not of the subset we kept. This
costs a second pass over each file and is worth it.
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, asdict
from pathlib import Path

import numpy as np
import pandas as pd

from . import features as F
from .ctu13 import SCENARIO_FAMILY

log = logging.getLogger(__name__)

CHUNK = 250_000

USECOLS = [
    "StartTime", "Dur", "Proto", "SrcAddr", "Sport", "Dir", "DstAddr",
    "Dport", "State", "TotPkts", "TotBytes", "SrcBytes", "Label",
]


@dataclass
class IngestReport:
    capture: str
    scenario: int | None
    family: str
    total_flows: int
    botnet: int
    normal: int
    background_dropped: int
    hosts_tracked: int
    working_flows: int
    sealed_flows: int
    seal_fraction: float
    host_days: int

    def to_dict(self) -> dict:
        return asdict(self)

    def summary(self) -> str:
        return (
            f"{self.capture} (scenario {self.scenario}, family {self.family}): "
            f"{self.total_flows} flows -> botnet {self.botnet}, normal "
            f"{self.normal}, background dropped {self.background_dropped}\n"
            f"    working {self.working_flows}, sealed {self.sealed_flows} "
            f"({self.seal_fraction:.1%}), {self.host_days} host-days, "
            f"{self.hosts_tracked} hosts tracked for session stats"
        )


# ---------------------------------------------------------------------------
# Sequestration
# ---------------------------------------------------------------------------

def seal_bucket(capture: str, row_key: str, *, salt: str = "tiresias-phase1") -> int:
    """Deterministic 0-99 bucket for a flow.

    Keyed on content, not row order, so re-ingesting the same file always seals
    the same flows -- which is what makes the seal auditable.
    """
    digest = hashlib.blake2b(
        f"{salt}|{capture}|{row_key}".encode(), digest_size=8
    ).digest()
    return int.from_bytes(digest, "little") % 100


# ---------------------------------------------------------------------------
# Label parsing
# ---------------------------------------------------------------------------

def classify(label: pd.Series) -> pd.Series:
    text = label.astype(str)
    return pd.Series(
        np.select(
            [
                text.str.contains("Botnet", case=False, na=False),
                text.str.contains("Normal", case=False, na=False),
                text.str.contains("Background", case=False, na=False),
            ],
            ["botnet", "normal", "background"],
            default="unknown",
        ),
        index=label.index,
    )


# ---------------------------------------------------------------------------
# Pass 1: which hosts matter
# ---------------------------------------------------------------------------

def _hosts_of_interest(path: Path) -> set[str]:
    """Source addresses appearing in any botnet or normal flow."""
    hosts: set[str] = set()
    for chunk in pd.read_csv(path, usecols=["SrcAddr", "Label"],
                             chunksize=CHUNK, low_memory=False):
        kind = classify(chunk["Label"])
        keep = chunk.loc[kind.isin(["botnet", "normal"]), "SrcAddr"]
        hosts.update(keep.astype(str).str.strip())
    return hosts


# ---------------------------------------------------------------------------
# Pass 2: features
# ---------------------------------------------------------------------------

def _session_stats(frame: pd.DataFrame) -> pd.DataFrame:
    """Beaconing regularity per (src, dst), plus per-source fan-out.

    Computed over the host's *full* traffic; see module docstring.
    """
    work = frame[["src_ip", "dst_ip", "ts"]].dropna().sort_values("ts")
    rows = []
    for (src, dst), group in work.groupby(["src_ip", "dst_ip"], sort=False):
        times = group["ts"].to_numpy()
        count = len(times)
        if count >= 2:
            gaps = np.diff(times)
            gaps = gaps[gaps >= 0]
            mean_gap = float(gaps.mean()) if gaps.size else 0.0
            std_gap = float(gaps.std()) if gaps.size else 0.0
            cv = std_gap / mean_gap if mean_gap > 0 else 0.0
            median_gap = float(np.median(gaps)) if gaps.size else 0.0
            mad = float(np.median(np.abs(gaps - median_gap))) if gaps.size else 0.0
            mad_norm = mad / median_gap if median_gap > 0 else 0.0
            span = float(times[-1] - times[0])
        else:
            mean_gap = cv = mad_norm = span = 0.0
        rows.append({
            "src_ip": src, "dst_ip": dst,
            "beacon_count": float(count),
            "beacon_interval_mean": mean_gap,
            "beacon_interval_cv": cv,
            "beacon_interval_mad": mad_norm,
            "session_span": span,
        })
    session = pd.DataFrame(rows)
    fanout = (work.groupby("src_ip")["dst_ip"].nunique()
              .rename("session_fanout").reset_index())
    return session.merge(fanout, on="src_ip", how="left")


def _flow_features(chunk: pd.DataFrame) -> pd.DataFrame:
    out = pd.DataFrame(index=chunk.index)
    out["ts"] = pd.to_datetime(chunk["StartTime"], errors="coerce").astype("int64") / 1e9
    out["src_ip"] = chunk["SrcAddr"].astype(str).str.strip()
    out["dst_ip"] = chunk["DstAddr"].astype(str).str.strip()
    out["dst_port"] = pd.to_numeric(chunk.get("Dport"), errors="coerce").astype("Int64").astype("string")
    out["proto"] = chunk["Proto"].astype(str).str.lower().str.strip()
    out["conn_state"] = chunk.get("State").astype(str)
    # binetflow has no protocol-analyser guess; leave `service` null rather than
    # inventing one from the port, which would smuggle port identity back in
    # under a different name.
    out["service"] = np.nan

    duration = pd.to_numeric(chunk["Dur"], errors="coerce").fillna(0.0)
    total_bytes = pd.to_numeric(chunk["TotBytes"], errors="coerce").fillna(0.0)
    src_bytes = pd.to_numeric(chunk["SrcBytes"], errors="coerce").fillna(0.0)
    total_pkts = pd.to_numeric(chunk["TotPkts"], errors="coerce").fillna(0.0)
    resp_bytes = (total_bytes - src_bytes).clip(lower=0.0)

    out["duration"] = duration
    out["orig_bytes"] = src_bytes
    out["resp_bytes"] = resp_bytes
    # binetflow gives only a combined packet count. Split it in proportion to
    # bytes rather than leaving the direction features empty -- an approximation,
    # and recorded as one in DECISIONS.md.
    ratio = np.where(total_bytes > 0, src_bytes / total_bytes, 0.5)
    out["orig_pkts"] = (total_pkts * ratio).round()
    out["resp_pkts"] = (total_pkts * (1 - ratio)).round()
    out["byte_ratio"] = np.where(total_bytes > 0, src_bytes / total_bytes, 0.5)
    out["pkt_ratio"] = out["byte_ratio"]
    out["mean_pkt_size_orig"] = np.where(
        out["orig_pkts"] > 0, out["orig_bytes"] / out["orig_pkts"].replace(0, np.nan), 0.0)
    out["mean_pkt_size_resp"] = np.where(
        out["resp_pkts"] > 0, out["resp_bytes"] / out["resp_pkts"].replace(0, np.nan), 0.0)
    safe = duration.clip(lower=1e-3)
    out["bytes_per_sec"] = total_bytes / safe
    out["pkts_per_sec"] = total_pkts / safe
    out["log_duration"] = np.log1p(duration)
    out["log_total_bytes"] = np.log1p(total_bytes)

    hour = (out["ts"] // 3600) % 24
    out["hour_of_day"] = hour
    out["hour_sin"] = np.sin(2 * np.pi * hour / 24.0)
    out["hour_cos"] = np.cos(2 * np.pi * hour / 24.0)

    parts = out["dst_ip"].str.split(".", expand=True)
    if parts.shape[1] >= 3:
        out["dst_ip_24"] = parts[0] + "." + parts[1] + "." + parts[2]
        out["dst_ip_16"] = parts[0] + "." + parts[1]
    else:
        out["dst_ip_24"] = out["dst_ip"]
        out["dst_ip_16"] = out["dst_ip"]
    return out


def ingest(
    path: str | Path,
    *,
    capture: str,
    scenario: int | None = None,
    family: str | None = None,
    seal_percent: int = 20,
    include_background: bool = False,
) -> tuple[pd.DataFrame, pd.DataFrame, IngestReport]:
    """Return (working, sealed, report)."""
    path = Path(path)
    if family is None:
        if scenario is None or scenario not in SCENARIO_FAMILY:
            raise ValueError("Provide family= or a scenario in 1..13")
        family = SCENARIO_FAMILY[scenario]

    hosts = _hosts_of_interest(path)
    log.info("%s: %d hosts of interest", capture, len(hosts))

    kept, host_traffic = [], []
    counts = {"botnet": 0, "normal": 0, "background": 0, "unknown": 0}
    total = 0

    for chunk in pd.read_csv(path, usecols=USECOLS, chunksize=CHUNK, low_memory=False):
        total += len(chunk)
        kind = classify(chunk["Label"])
        for key in counts:
            counts[key] += int((kind == key).sum())

        src = chunk["SrcAddr"].astype(str).str.strip()
        host_rows = chunk[src.isin(hosts)]
        if not host_rows.empty:
            host_traffic.append(_flow_features(host_rows)[["src_ip", "dst_ip", "ts"]])

        wanted = ["botnet", "normal"] + (["background"] if include_background else [])
        mask = kind.isin(wanted)
        if not mask.any():
            continue
        sub = chunk[mask]
        feats = _flow_features(sub)
        feats["label"] = (kind[mask] == "botnet").astype(int).to_numpy()
        feats["family"] = np.where(feats["label"] == 1, family, "benign")
        feats["capture"] = capture
        kept.append(feats)

    if not kept:
        raise ValueError(f"{path} produced no botnet or normal flows")

    frame = pd.concat(kept, ignore_index=True)

    session = _session_stats(pd.concat(host_traffic, ignore_index=True))
    frame = frame.merge(session, on=["src_ip", "dst_ip"], how="left")

    # Stable identity for a binetflow row, used for both uid and the seal.
    key = (frame["src_ip"] + "|" + frame["dst_ip"] + "|"
           + frame["dst_port"].astype(str) + "|" + frame["ts"].round(6).astype(str))
    frame["uid"] = [
        hashlib.blake2b(f"{capture}|{k}".encode(), digest_size=8).hexdigest()
        for k in key
    ]
    buckets = np.array([seal_bucket(capture, k) for k in key])

    # The host-day key MUST include the capture. CTU-13 reuses the same internal
    # addresses (147.32.x.x) across scenarios, and several scenarios were
    # recorded on the same date -- so `src_ip|date` silently merges flows from
    # different captures, and therefore different families, into one "host-day".
    # Observed on the real data: 71 of 229 keys spanned multiple captures, which
    # absorbed every Virut host-day into an Rbot one and would have made a
    # family-disjoint split unenforceable at the reporting unit.
    frame["host_day"] = (
        frame["capture"].astype(str) + "|" + frame["src_ip"] + "|"
        + pd.to_datetime(frame["ts"], unit="s").dt.strftime("%Y-%m-%d")
    )

    for feature in F.SCHEMA:
        if feature.name not in frame.columns:
            frame[feature.name] = np.nan
    frame = frame[[f.name for f in F.SCHEMA]]
    F.validate_frame(frame.columns)

    sealed_mask = buckets < seal_percent
    working, sealed = frame[~sealed_mask].copy(), frame[sealed_mask].copy()

    report = IngestReport(
        capture=capture,
        scenario=scenario,
        family=family,
        total_flows=total,
        botnet=counts["botnet"],
        normal=counts["normal"],
        background_dropped=counts["background"] if not include_background else 0,
        hosts_tracked=len(hosts),
        working_flows=int(len(working)),
        sealed_flows=int(len(sealed)),
        seal_fraction=float(sealed_mask.mean()) if len(frame) else 0.0,
        host_days=int(working["host_day"].nunique()),
    )
    return working, sealed, report
