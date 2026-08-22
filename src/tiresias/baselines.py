"""The two baselines ARGUS has to beat.

**JA4+ matching** is what a competent defender already has for free. Build a
known-bad fingerprint set from training families, apply it to held-out families.
Expect it to look bad on unseen families -- that is the point. If JA4+ matching
already generalises across families, there is no gap for ARGUS to fill and you
have learned that very cheaply.

**Time-lagged IOC matching** is the baseline everyone forgets and the one most
likely to kill a project like this. A naive IOC baseline (match against today's
feed) is unfairly weak, because it gives the defender knowledge from the future.
The honest version matches each flow at time t against the feeds *as they existed
at time t*, using `first_seen_utc` from Feodo Tracker and ThreatFox. That is what
a defender who subscribes to threat intel actually has, and it is strong.

If time-lagged IOC matching catches most of what ARGUS catches, the value
proposition collapses to "we find it a few days earlier" -- which may still be a
real product, but it is a different product from the one in the positioning
one-pager. Better to learn that in week one.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, asdict
from pathlib import Path

import numpy as np
import pandas as pd

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# JA4+ baseline
# ---------------------------------------------------------------------------

JA4_KEYS = ("ja4", "ja4h", "ja4t")


class JA4Baseline:
    """Known-bad fingerprint membership.

    `min_support` and `max_benign_rate` matter: a JA4 shared by a botnet and by
    every Chrome install on the network is not a detection, it is a false-positive
    generator. Fingerprints appearing in benign training traffic above the rate
    threshold are excluded, which is what a competent analyst would do by hand.
    """

    def __init__(self, keys: tuple[str, ...] = JA4_KEYS, *,
                 min_support: int = 3, max_benign_rate: float = 0.001):
        self.keys = keys
        self.min_support = min_support
        self.max_benign_rate = max_benign_rate
        self.known_bad: dict[str, set[str]] = {}
        self.excluded_shared: dict[str, int] = {}

    def fit(self, train: pd.DataFrame) -> "JA4Baseline":
        mal = train[train["label"] == 1]
        ben = train[train["label"] == 0]
        n_ben = max(len(ben), 1)

        for key in self.keys:
            if key not in train.columns:
                continue
            mal_counts = mal[key].dropna().astype(str).value_counts()
            candidates = set(mal_counts[mal_counts >= self.min_support].index)

            ben_counts = ben[key].dropna().astype(str).value_counts()
            too_common = {
                fp for fp in candidates
                if ben_counts.get(fp, 0) / n_ben > self.max_benign_rate
            }
            self.known_bad[key] = candidates - too_common
            self.excluded_shared[key] = len(too_common)
            log.info(
                "JA4 baseline %s: %d known-bad fingerprints (%d excluded as too common)",
                key, len(self.known_bad[key]), len(too_common),
            )
        return self

    def score(self, frame: pd.DataFrame) -> np.ndarray:
        """Number of matching known-bad fingerprint families.

        Integer-valued and coarse, which is honest: fingerprint matching is a
        binary-ish decision and pretending otherwise would flatter the baseline's
        PR-AUC in a way a real deployment would not enjoy.
        """
        score = np.zeros(len(frame), dtype=float)
        for key, fingerprints in self.known_bad.items():
            if key not in frame.columns or not fingerprints:
                continue
            score += frame[key].astype(str).isin(fingerprints).to_numpy(dtype=float)
        return score


# ---------------------------------------------------------------------------
# Time-lagged IOC baseline
# ---------------------------------------------------------------------------

@dataclass
class IOCCoverage:
    n_malicious: int
    n_matched: int
    coverage: float
    median_lead_days: float
    p25_lead_days: float
    p75_lead_days: float
    n_iocs: int
    matched_without_lag: int
    coverage_without_lag: float

    def to_dict(self) -> dict:
        return asdict(self)

    def summary(self) -> str:
        return (
            f"Time-lagged IOC baseline: {self.n_matched}/{self.n_malicious} "
            f"malicious flows matched ({self.coverage:.2%}) against {self.n_iocs} IOCs.\n"
            f"    Lead time (IOC first_seen before flow): median "
            f"{self.median_lead_days:.1f}d [p25 {self.p25_lead_days:.1f}, "
            f"p75 {self.p75_lead_days:.1f}]\n"
            f"    Without the time lag (cheating -- today's feed): "
            f"{self.coverage_without_lag:.2%}. The gap between these two numbers is "
            f"how much a naive IOC baseline flatters itself."
        )


def load_feodo(path: str | Path) -> pd.DataFrame:
    """Parse the Feodo Tracker CSV blocklist.

    Feodo ships '#'-prefixed comment lines above the header. Columns:
    first_seen_utc, dst_ip, dst_port, c2_status, last_online, malware.
    """
    path = Path(path)
    rows = [
        line for line in path.read_text(errors="replace").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not rows:
        return pd.DataFrame(columns=["ioc", "type", "first_seen", "family"])

    import io as _io
    frame = pd.read_csv(_io.StringIO("\n".join(rows)))
    frame.columns = [c.strip().strip('"') for c in frame.columns]

    out = pd.DataFrame()
    out["ioc"] = frame.get("dst_ip", pd.Series(dtype=str)).astype(str).str.strip()
    out["type"] = "ip"
    out["first_seen"] = pd.to_datetime(
        frame.get("first_seen_utc"), errors="coerce", utc=True
    )
    out["family"] = frame.get("malware", "unknown")
    out["port"] = pd.to_numeric(frame.get("dst_port"), errors="coerce")
    return out.dropna(subset=["ioc", "first_seen"])


def load_threatfox(path: str | Path) -> pd.DataFrame:
    """Parse a ThreatFox CSV or JSON export into the common IOC schema."""
    path = Path(path)
    if path.suffix.lower() == ".json":
        import json

        payload = json.loads(path.read_text(errors="replace"))
        records = []
        # ThreatFox JSON is keyed by IOC id, each value a single-element list.
        iterator = payload.values() if isinstance(payload, dict) else payload
        for entry in iterator:
            item = entry[0] if isinstance(entry, list) and entry else entry
            if not isinstance(item, dict):
                continue
            records.append(
                {
                    "ioc": str(item.get("ioc_value", item.get("ioc", ""))).strip(),
                    "type": str(item.get("ioc_type", "")),
                    "first_seen": item.get("first_seen_utc"),
                    "family": item.get("malware_printable", "unknown"),
                }
            )
        frame = pd.DataFrame(records)
    else:
        rows = [
            line for line in path.read_text(errors="replace").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        import io as _io

        frame = pd.read_csv(_io.StringIO("\n".join(rows)), skipinitialspace=True)
        frame.columns = [c.strip().strip('"') for c in frame.columns]
        frame = frame.rename(
            columns={
                "ioc_value": "ioc",
                "ioc_type": "type",
                "first_seen_utc": "first_seen",
                "malware_printable": "family",
            }
        )

    for col in ("ioc", "type", "first_seen", "family"):
        if col not in frame.columns:
            frame[col] = np.nan

    frame["ioc"] = frame["ioc"].astype(str).str.strip().str.strip('"')
    # ThreatFox encodes ip:port for C2 entries; the port belongs in its own column.
    split = frame["ioc"].str.rsplit(":", n=1, expand=True)
    if split.shape[1] == 2:
        looks_like_port = split[1].str.fullmatch(r"\d{1,5}").fillna(False)
        frame.loc[looks_like_port, "ioc"] = split.loc[looks_like_port, 0]
    frame["first_seen"] = pd.to_datetime(frame["first_seen"], errors="coerce", utc=True)
    return frame[["ioc", "type", "first_seen", "family"]].dropna(subset=["ioc", "first_seen"])


class TimeLaggedIOCBaseline:
    """Match flows against IOCs known at the time of the flow.

    `lag_days` adds operational delay on top of first-seen: feeds do not reach a
    sensor instantly. Zero is the optimistic case; one to three days is more
    realistic and worth reporting alongside.
    """

    def __init__(self, iocs: pd.DataFrame, *, lag_days: float = 0.0):
        self.iocs = iocs.dropna(subset=["ioc", "first_seen"]).copy()
        self.lag = pd.Timedelta(days=lag_days)
        # Earliest first_seen wins: an IOC re-listed later is still known from
        # its first appearance.
        self._earliest = (
            self.iocs.groupby("ioc")["first_seen"].min().to_dict()
        )

    def score(self, frame: pd.DataFrame, *, keys: tuple[str, ...] = ("dst_ip", "sni", "http_host")) -> np.ndarray:
        """1.0 where the flow hits an IOC already known at flow time."""
        flow_time = pd.to_datetime(frame["ts"], unit="s", errors="coerce", utc=True)
        score = np.zeros(len(frame), dtype=float)

        for key in keys:
            if key not in frame.columns:
                continue
            values = frame[key].astype(str)
            first_seen = values.map(self._earliest)
            known = pd.notna(first_seen) & (
                pd.to_datetime(first_seen, utc=True) + self.lag <= flow_time
            )
            score = np.maximum(score, known.to_numpy(dtype=float))
        return score

    def coverage(
        self, frame: pd.DataFrame, *, keys: tuple[str, ...] = ("dst_ip", "sni", "http_host")
    ) -> IOCCoverage:
        """Coverage and lead time on malicious flows -- the numbers for §4."""
        mal = frame[frame["label"] == 1]
        if mal.empty:
            raise ValueError("No malicious flows to measure IOC coverage against")

        matched = self.score(mal, keys=keys)
        flow_time = pd.to_datetime(mal["ts"], unit="s", errors="coerce", utc=True)

        leads: list[float] = []
        for key in keys:
            if key not in mal.columns:
                continue
            first_seen = pd.to_datetime(
                mal[key].astype(str).map(self._earliest), utc=True
            )
            delta = (flow_time - first_seen).dt.total_seconds() / 86400.0
            leads.extend(delta.dropna()[delta.dropna() >= 0].tolist())

        # The 'cheating' comparison: ignore first_seen entirely.
        all_iocs = set(self._earliest)
        naive = np.zeros(len(mal), dtype=float)
        for key in keys:
            if key in mal.columns:
                naive = np.maximum(
                    naive, mal[key].astype(str).isin(all_iocs).to_numpy(dtype=float)
                )

        leads_arr = np.asarray(leads, dtype=float)
        return IOCCoverage(
            n_malicious=int(len(mal)),
            n_matched=int(matched.sum()),
            coverage=float(matched.mean()),
            median_lead_days=float(np.median(leads_arr)) if leads_arr.size else float("nan"),
            p25_lead_days=float(np.quantile(leads_arr, 0.25)) if leads_arr.size else float("nan"),
            p75_lead_days=float(np.quantile(leads_arr, 0.75)) if leads_arr.size else float("nan"),
            n_iocs=int(len(self._earliest)),
            matched_without_lag=int(naive.sum()),
            coverage_without_lag=float(naive.mean()),
        )


def load_iocs(feodo: str | Path | None = None,
              threatfox: str | Path | None = None) -> pd.DataFrame:
    frames = []
    if feodo:
        frames.append(load_feodo(feodo))
    if threatfox:
        frames.append(load_threatfox(threatfox))
    if not frames:
        raise ValueError("Provide at least one of feodo= or threatfox=")
    combined = pd.concat(frames, ignore_index=True)
    log.info("Loaded %d IOCs from %d feed(s)", len(combined), len(frames))
    return combined
