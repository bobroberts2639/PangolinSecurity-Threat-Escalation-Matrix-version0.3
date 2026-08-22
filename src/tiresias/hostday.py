"""Host-day aggregation — the unit the runbook requires results be reported at.

§5, first line: *"Report at host-day, not per-flow."* This module is what makes
that possible, and it replaces the flow table as the modelling substrate rather
than sitting on top of it.

Three reasons the unit matters, beyond compliance:

* **Per-flow FPR is not a number an operator feels.** They experience alerts per
  monitored host per day. A detector at "0.1% of flows" on a link carrying
  millions of flows is unusable, and the per-flow figure hides that.
* **Per-flow evaluation lets one noisy host carry the result.** An infected host
  emitting 100k flows contributes 100k positives; aggregating to host-day gives
  it one vote, which is the honest weighting.
* **It is the only way to reach the required operating points.** 1e-4 and 1e-5
  per host-day need 10k-100k benign host-days. CTU-13's background traffic
  supplies ~3.2M of them; the labelled-only subset supplies 307.

Design notes
------------
**Streaming, single pass.** ~20M flows will not fit in memory as a table. Every
statistic here is either a running sum or a small per-key accumulator.

**Beaconing is computed online.** binetflow is ordered by `StartTime`, so
inter-arrival gaps can be accumulated with a running (count, sum, sum-of-squares)
per host-day rather than storing timestamps. This is computed over the host's
connections that day rather than per (host, destination) pair — the per-pair
version needs sorted times per pair and does not stream.

**Provenance is carried, not discarded.** A host-day whose flows are all CTU-13
`Background` is labelled benign but tagged `unverified`: it is traffic nobody
checked, not traffic confirmed clean. Excluding it entirely was the earlier
policy and left the corpus 30x too coarse to measure the required FPR; tagging
keeps the denominator honest and the caveat visible.
"""

from __future__ import annotations

import hashlib
import logging
import math
from collections import defaultdict
from dataclasses import dataclass, asdict, field
from pathlib import Path

import numpy as np
import pandas as pd

from .binetflow_ingest import CHUNK, USECOLS, classify
from .ctu13 import SCENARIO_FAMILY

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Schema, with the same group tagging discipline as the flow schema
# ---------------------------------------------------------------------------

HOSTDAY_META = (
    "host_day", "capture", "src_ip", "day", "family", "label", "provenance",
)

HOSTDAY_DST_IDENTITY = ("top_dst_ip", "top_dst_24")
HOSTDAY_DST_PORT = ("top_dst_port",)

HOSTDAY_BEHAVIOURAL = (
    "n_flows", "log_n_flows", "n_dst", "n_dst_24", "n_ports",
    "dst_concentration", "port_concentration",
    "dur_mean", "dur_max", "bytes_total", "log_bytes_total", "bytes_mean",
    "byte_ratio_mean", "pkts_total", "bytes_per_flow",
    "gap_mean", "gap_cv", "gap_min", "flows_per_active_hour",
    "active_hours", "first_hour_sin", "first_hour_cos", "span_seconds",
)

HOSTDAY_PROTOCOL = ("top_proto", "tcp_share", "udp_share", "top_state")

HOSTDAY_COLUMNS = (
    HOSTDAY_META + HOSTDAY_DST_IDENTITY + HOSTDAY_DST_PORT
    + HOSTDAY_BEHAVIOURAL + HOSTDAY_PROTOCOL
)

#: Stripped by the destination ablation at host-day level.
HOSTDAY_ABLATED = set(HOSTDAY_DST_IDENTITY) | set(HOSTDAY_DST_PORT)

HOSTDAY_NUMERIC = set(HOSTDAY_BEHAVIOURAL) | {"tcp_share", "udp_share"}
HOSTDAY_CATEGORICAL = (
    set(HOSTDAY_DST_IDENTITY) | set(HOSTDAY_DST_PORT)
    | {"top_proto", "top_state"}
)


def modelling_columns(*, ablate_destination: bool) -> tuple[list[str], list[str]]:
    """(numeric, categorical) columns a model may see."""
    numeric = sorted(HOSTDAY_NUMERIC)
    categorical = sorted(
        c for c in HOSTDAY_CATEGORICAL
        if not (ablate_destination and c in HOSTDAY_ABLATED)
    )
    return numeric, categorical


# ---------------------------------------------------------------------------
# Accumulator
# ---------------------------------------------------------------------------

class _Acc:
    """Running statistics for one host-day. Deliberately small."""

    __slots__ = (
        "n", "dur_sum", "dur_max", "bytes_sum", "pkts_sum", "ratio_sum",
        "dsts", "dst24s", "ports", "protos", "states", "hours",
        "last_ts", "gap_n", "gap_sum", "gap_sq", "gap_min",
        "first_ts", "last_seen_ts", "has_botnet", "has_labelled",
        "dst_counts", "port_counts",
    )

    def __init__(self) -> None:
        self.n = 0
        self.dur_sum = 0.0
        self.dur_max = 0.0
        self.bytes_sum = 0.0
        self.pkts_sum = 0.0
        self.ratio_sum = 0.0
        self.dsts: set[str] = set()
        self.dst24s: set[str] = set()
        self.ports: set[str] = set()
        self.protos: defaultdict[str, int] = defaultdict(int)
        self.states: defaultdict[str, int] = defaultdict(int)
        self.hours: set[int] = set()
        self.dst_counts: defaultdict[str, int] = defaultdict(int)
        self.port_counts: defaultdict[str, int] = defaultdict(int)
        self.last_ts: float | None = None
        self.gap_n = 0
        self.gap_sum = 0.0
        self.gap_sq = 0.0
        self.gap_min = math.inf
        self.first_ts: float | None = None
        self.last_seen_ts = 0.0
        self.has_botnet = False
        self.has_labelled = False

    def add(self, ts, dur, tot_bytes, src_bytes, tot_pkts, dst, dst24, port,
            proto, state, hour, kind) -> None:
        self.n += 1
        self.dur_sum += dur
        self.dur_max = max(self.dur_max, dur)
        self.bytes_sum += tot_bytes
        self.pkts_sum += tot_pkts
        self.ratio_sum += (src_bytes / tot_bytes) if tot_bytes > 0 else 0.5
        self.dsts.add(dst)
        self.dst24s.add(dst24)
        self.ports.add(port)
        self.dst_counts[dst] += 1
        self.port_counts[port] += 1
        self.protos[proto] += 1
        self.states[state] += 1
        self.hours.add(hour)
        if self.first_ts is None:
            self.first_ts = ts
        self.last_seen_ts = ts
        if self.last_ts is not None:
            gap = ts - self.last_ts
            if gap >= 0:
                self.gap_n += 1
                self.gap_sum += gap
                self.gap_sq += gap * gap
                self.gap_min = min(self.gap_min, gap)
        self.last_ts = ts
        if kind == "botnet":
            self.has_botnet = True
            self.has_labelled = True
        elif kind == "normal":
            self.has_labelled = True

    def finish(self, key: str, capture: str, src_ip: str, day: str,
               family: str) -> dict:
        gap_mean = self.gap_sum / self.gap_n if self.gap_n else 0.0
        if self.gap_n:
            var = max(self.gap_sq / self.gap_n - gap_mean * gap_mean, 0.0)
            gap_cv = math.sqrt(var) / gap_mean if gap_mean > 0 else 0.0
        else:
            gap_cv = 0.0
        top_dst = max(self.dst_counts.items(), key=lambda kv: kv[1])[0]
        top_port = max(self.port_counts.items(), key=lambda kv: kv[1])[0]
        top_proto = max(self.protos.items(), key=lambda kv: kv[1])[0]
        top_state = max(self.states.items(), key=lambda kv: kv[1])[0]
        span = max(self.last_seen_ts - (self.first_ts or 0.0), 0.0)
        active_hours = max(len(self.hours), 1)
        first_hour = (int(self.first_ts or 0) // 3600) % 24

        return {
            "host_day": key,
            "capture": capture,
            "src_ip": src_ip,
            "day": day,
            "family": family if self.has_botnet else "benign",
            "label": 1 if self.has_botnet else 0,
            "provenance": "verified" if self.has_labelled else "unverified",
            "top_dst_ip": top_dst,
            "top_dst_24": ".".join(top_dst.split(".")[:3]),
            "top_dst_port": top_port,
            "n_flows": float(self.n),
            "log_n_flows": math.log1p(self.n),
            "n_dst": float(len(self.dsts)),
            "n_dst_24": float(len(self.dst24s)),
            "n_ports": float(len(self.ports)),
            "dst_concentration": self.dst_counts[top_dst] / self.n,
            "port_concentration": self.port_counts[top_port] / self.n,
            "dur_mean": self.dur_sum / self.n,
            "dur_max": self.dur_max,
            "bytes_total": self.bytes_sum,
            "log_bytes_total": math.log1p(self.bytes_sum),
            "bytes_mean": self.bytes_sum / self.n,
            "byte_ratio_mean": self.ratio_sum / self.n,
            "pkts_total": self.pkts_sum,
            "bytes_per_flow": self.bytes_sum / self.n,
            "gap_mean": gap_mean,
            "gap_cv": gap_cv,
            "gap_min": 0.0 if self.gap_min is math.inf else float(self.gap_min),
            "flows_per_active_hour": self.n / active_hours,
            "active_hours": float(len(self.hours)),
            "first_hour_sin": math.sin(2 * math.pi * first_hour / 24.0),
            "first_hour_cos": math.cos(2 * math.pi * first_hour / 24.0),
            "span_seconds": span,
            "top_proto": top_proto,
            "tcp_share": self.protos.get("tcp", 0) / self.n,
            "udp_share": self.protos.get("udp", 0) / self.n,
            "top_state": top_state,
        }


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

@dataclass
class HostDayReport:
    capture: str
    scenario: int | None
    family: str
    flows_read: int
    host_days: int
    malicious: int
    benign_verified: int
    benign_unverified: int
    working: int
    sealed: int
    seal_fraction: float

    def to_dict(self) -> dict:
        return asdict(self)

    def summary(self) -> str:
        return (
            f"{self.capture} (s{self.scenario}, {self.family}): "
            f"{self.flows_read:,} flows -> {self.host_days:,} host-days "
            f"[mal {self.malicious}, benign verified {self.benign_verified:,}, "
            f"benign unverified {self.benign_unverified:,}] "
            f"working {self.working:,} / sealed {self.sealed:,} "
            f"({self.seal_fraction:.1%})"
        )


def seal_bucket(host_day: str, *, salt: str = "tiresias-phase1-hostday") -> int:
    """Deterministic 0-99 bucket, keyed on the host-day itself.

    Sealing at the *evaluation unit* rather than the flow: a sealed host-day is
    entirely absent from the working set, so no part of it can inform a model
    that is later tested on it.
    """
    digest = hashlib.blake2b(f"{salt}|{host_day}".encode(), digest_size=8).digest()
    return int.from_bytes(digest, "little") % 100


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------

def aggregate_capture(
    path: str | Path,
    *,
    capture: str,
    scenario: int | None = None,
    family: str | None = None,
    seal_percent: int = 20,
) -> tuple[pd.DataFrame, pd.DataFrame, HostDayReport]:
    """Stream one binetflow file into host-day rows. Returns (working, sealed, report)."""
    path = Path(path)
    if family is None:
        if scenario is None or scenario not in SCENARIO_FAMILY:
            raise ValueError("Provide family= or scenario in 1..13")
        family = SCENARIO_FAMILY[scenario]

    acc: dict[tuple[str, str], _Acc] = {}
    flows_read = 0

    for chunk in pd.read_csv(path, usecols=USECOLS, chunksize=CHUNK, low_memory=False):
        flows_read += len(chunk)
        kind = classify(chunk["Label"]).to_numpy()

        ts = pd.to_datetime(chunk["StartTime"], errors="coerce")
        day = ts.dt.strftime("%Y-%m-%d").to_numpy()
        epoch = (ts.astype("int64") / 1e9).to_numpy()
        src = chunk["SrcAddr"].astype(str).str.strip().to_numpy()
        dst = chunk["DstAddr"].astype(str).str.strip().to_numpy()
        port = chunk["Dport"].astype(str).str.strip().to_numpy()
        proto = chunk["Proto"].astype(str).str.lower().str.strip().to_numpy()
        state = chunk["State"].astype(str).str.strip().to_numpy()
        dur = pd.to_numeric(chunk["Dur"], errors="coerce").fillna(0.0).to_numpy()
        tb = pd.to_numeric(chunk["TotBytes"], errors="coerce").fillna(0.0).to_numpy()
        sb = pd.to_numeric(chunk["SrcBytes"], errors="coerce").fillna(0.0).to_numpy()
        tp = pd.to_numeric(chunk["TotPkts"], errors="coerce").fillna(0.0).to_numpy()
        hour = ((epoch // 3600) % 24).astype(int)

        for i in range(len(chunk)):
            d = day[i]
            if d is None or d != d:  # NaT
                continue
            key = (src[i], d)
            entry = acc.get(key)
            if entry is None:
                entry = acc[key] = _Acc()
            entry.add(
                epoch[i], dur[i], tb[i], sb[i], tp[i], dst[i],
                ".".join(dst[i].split(".")[:3]), port[i], proto[i], state[i],
                hour[i], kind[i],
            )

    rows = []
    for (src_ip, day), entry in acc.items():
        key = f"{capture}|{src_ip}|{day}"
        rows.append(entry.finish(key, capture, src_ip, day, family))

    frame = pd.DataFrame(rows, columns=list(HOSTDAY_COLUMNS))
    buckets = np.array([seal_bucket(k) for k in frame["host_day"]])
    sealed_mask = buckets < seal_percent
    working, sealed = frame[~sealed_mask].copy(), frame[sealed_mask].copy()

    report = HostDayReport(
        capture=capture, scenario=scenario, family=family,
        flows_read=flows_read, host_days=len(frame),
        malicious=int((frame["label"] == 1).sum()),
        benign_verified=int(((frame["label"] == 0)
                             & (frame["provenance"] == "verified")).sum()),
        benign_unverified=int(((frame["label"] == 0)
                               & (frame["provenance"] == "unverified")).sum()),
        working=int(len(working)), sealed=int(len(sealed)),
        seal_fraction=float(sealed_mask.mean()) if len(frame) else 0.0,
    )
    return working, sealed, report
