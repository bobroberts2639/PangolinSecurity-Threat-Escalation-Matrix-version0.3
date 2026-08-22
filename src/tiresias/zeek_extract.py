"""Zeek logs -> flow feature table (Parquet).

Reads conn.log plus whatever of ssl.log / http.log / ssh.log exists, joins them
on Zeek's connection `uid`, derives per-flow and per-session features, and writes
a single Parquet file tagged against `features.SCHEMA`.

Handles both Zeek TSV (the default) and JSON-lines output.

Usage
-----
    python -m tiresias.cli extract \\
        --zeek-dir data/zeek/ctu13-scenario-01 \\
        --capture ctu13-01 --family neris --label 1 \\
        --out data/features/ctu13-01.parquet

Notes
-----
Labelling is per-capture by design. Stratosphere captures are mostly
single-family detonations, so the family and label belong to the capture rather
than the flow. For CTU-13, whose scenarios mix botnet / normal / background with
per-flow labels, pass `--label-file` with a uid->label mapping instead.
"""

from __future__ import annotations

import gzip
import io
import json
import logging
from pathlib import Path

import numpy as np
import pandas as pd

from . import features as F

log = logging.getLogger(__name__)

ZEEK_UNSET = {"-", "(empty)", ""}


# ---------------------------------------------------------------------------
# Zeek log reading
# ---------------------------------------------------------------------------

def _open(path: Path) -> io.TextIOBase:
    if path.suffix == ".gz":
        return gzip.open(path, "rt", errors="replace")
    return path.open("r", errors="replace")


def read_zeek_log(path: Path) -> pd.DataFrame:
    """Read a Zeek log in TSV or JSON-lines form into a DataFrame."""
    if not path.exists():
        return pd.DataFrame()

    with _open(path) as fh:
        first = fh.readline()
        if not first:
            return pd.DataFrame()
        fh.seek(0)

        if first.lstrip().startswith("{"):
            return pd.read_json(fh, lines=True)

        # TSV with #-prefixed headers
        fields: list[str] = []
        separator = "\t"
        data_lines: list[str] = []
        for line in fh:
            if line.startswith("#"):
                if line.startswith("#separator"):
                    sep = line.split(None, 1)[1].strip()
                    separator = sep.encode().decode("unicode_escape")
                elif line.startswith("#fields"):
                    fields = line.rstrip("\n").split(separator)[1:]
                continue
            data_lines.append(line)

    if not fields:
        log.warning("No #fields header in %s; skipping", path)
        return pd.DataFrame()

    frame = pd.read_csv(
        io.StringIO("".join(data_lines)),
        sep=separator,
        names=fields,
        na_values=list(ZEEK_UNSET),
        low_memory=False,
        engine="python" if len(separator) > 1 else "c",
    )
    return frame


def _first_existing(zeek_dir: Path, stem: str) -> Path | None:
    for candidate in (f"{stem}.log", f"{stem}.log.gz"):
        path = zeek_dir / candidate
        if path.exists():
            return path
    return None


# ---------------------------------------------------------------------------
# Feature derivation
# ---------------------------------------------------------------------------

def _ip_prefix(series: pd.Series, octets: int) -> pd.Series:
    """Truncate dotted-quad IPv4 to /24 or /16. IPv6 passes through unchanged."""
    def trunc(value: object) -> object:
        if not isinstance(value, str) or ":" in value:
            return value
        parts = value.split(".")
        if len(parts) != 4:
            return value
        return ".".join(parts[:octets])
    return series.map(trunc)


def _split_ja4(series: pd.Series) -> pd.DataFrame:
    """JA4 is `a_b_c`; the parts generalise differently, so expose them."""
    parts = series.fillna("").astype(str).str.split("_", n=2, expand=True)
    for i in range(3):
        if i not in parts.columns:
            parts[i] = ""
    parts.columns = ["ja4_a", "ja4_b", "ja4_c"][: parts.shape[1]]
    return parts[["ja4_a", "ja4_b", "ja4_c"]].replace("", np.nan)


def derive_flow_features(conn: pd.DataFrame) -> pd.DataFrame:
    """Per-connection numeric features from conn.log."""
    out = pd.DataFrame(index=conn.index)

    for col in ("duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts"):
        out[col] = pd.to_numeric(conn.get(col), errors="coerce").fillna(0.0)

    total_bytes = out["orig_bytes"] + out["resp_bytes"]
    total_pkts = out["orig_pkts"] + out["resp_pkts"]

    # Ratios are the discriminative part; guard the zero denominators rather
    # than letting NaN propagate into the index.
    out["byte_ratio"] = np.where(total_bytes > 0, out["orig_bytes"] / total_bytes, 0.5)
    out["pkt_ratio"] = np.where(total_pkts > 0, out["orig_pkts"] / total_pkts, 0.5)
    out["mean_pkt_size_orig"] = np.where(
        out["orig_pkts"] > 0, out["orig_bytes"] / out["orig_pkts"], 0.0)
    out["mean_pkt_size_resp"] = np.where(
        out["resp_pkts"] > 0, out["resp_bytes"] / out["resp_pkts"], 0.0)

    safe_dur = out["duration"].clip(lower=1e-3)
    out["bytes_per_sec"] = total_bytes / safe_dur
    out["pkts_per_sec"] = total_pkts / safe_dur
    out["log_duration"] = np.log1p(out["duration"])
    out["log_total_bytes"] = np.log1p(total_bytes)
    return out


def derive_session_features(frame: pd.DataFrame) -> pd.DataFrame:
    """Beaconing regularity per (src_ip, dst_ip) pair, joined back to flows.

    Beaconing is the behavioural feature most likely to survive the ablation, so
    it is worth computing properly. The coefficient of variation of inter-arrival
    gaps is the cheap, robust version: automated C2 check-ins cluster near zero,
    human-driven traffic does not.

    Note this is computed on the (src, dst) pair -- it uses the destination for
    *grouping*, but the resulting features are timing statistics and carry no
    destination identity, so they are legitimately behavioural. The grouping key
    itself never reaches the model.
    """
    work = frame[["src_ip", "dst_ip", "ts"]].copy()
    work["ts"] = pd.to_numeric(work["ts"], errors="coerce")
    work = work.sort_values("ts")

    grouped = work.groupby(["src_ip", "dst_ip"], sort=False)

    stats = []
    for (src, dst), group in grouped:
        times = group["ts"].dropna().to_numpy()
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
        stats.append(
            {
                "src_ip": src,
                "dst_ip": dst,
                "beacon_count": float(count),
                "beacon_interval_mean": mean_gap,
                "beacon_interval_cv": cv,
                "beacon_interval_mad": mad_norm,
                "session_span": span,
            }
        )

    session = pd.DataFrame(stats)
    fanout = (
        work.groupby("src_ip")["dst_ip"].nunique().rename("session_fanout").reset_index()
    )
    session = session.merge(fanout, on="src_ip", how="left")
    return session


def derive_time_features(ts: pd.Series) -> pd.DataFrame:
    seconds = pd.to_numeric(ts, errors="coerce").fillna(0.0)
    hour = (seconds // 3600) % 24
    return pd.DataFrame(
        {
            "hour_of_day": hour,
            "hour_sin": np.sin(2 * np.pi * hour / 24.0),
            "hour_cos": np.cos(2 * np.pi * hour / 24.0),
        },
        index=ts.index,
    )


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def extract(
    zeek_dir: str | Path,
    *,
    capture: str,
    family: str = "unknown",
    label: int = 1,
    label_file: str | Path | None = None,
) -> pd.DataFrame:
    """Build the flow feature table for one Zeek output directory."""
    zeek_dir = Path(zeek_dir)

    conn_path = _first_existing(zeek_dir, "conn")
    if conn_path is None:
        raise FileNotFoundError(f"No conn.log in {zeek_dir}")
    conn = read_zeek_log(conn_path)
    if conn.empty:
        raise ValueError(f"conn.log in {zeek_dir} parsed to zero rows")

    frame = pd.DataFrame(index=conn.index)
    frame["uid"] = conn.get("uid", pd.Series(range(len(conn)))).astype(str)
    frame["ts"] = pd.to_numeric(conn.get("ts"), errors="coerce")
    frame["src_ip"] = conn.get("id.orig_h")
    frame["dst_ip"] = conn.get("id.resp_h")
    frame["dst_port"] = conn.get("id.resp_p").astype("string")
    frame["proto"] = conn.get("proto")
    frame["service"] = conn.get("service")
    frame["conn_state"] = conn.get("conn_state")

    frame = pd.concat([frame, derive_flow_features(conn)], axis=1)
    frame = pd.concat([frame, derive_time_features(frame["ts"])], axis=1)

    frame["dst_ip_24"] = _ip_prefix(frame["dst_ip"], 3)
    frame["dst_ip_16"] = _ip_prefix(frame["dst_ip"], 2)

    # -- protocol-specific logs, joined on uid ------------------------------
    ssl_path = _first_existing(zeek_dir, "ssl")
    if ssl_path:
        ssl = read_zeek_log(ssl_path)
        if not ssl.empty and "uid" in ssl:
            keep = {"uid": "uid"}
            for src, dst in (
                ("server_name", "sni"),
                ("ja4", "ja4"),
                ("ja4s", "ja4s"),
                ("subject", "cert_subject"),
                ("issuer", "cert_issuer"),
            ):
                if src in ssl.columns:
                    keep[src] = dst
            frame = frame.merge(
                ssl[list(keep)].rename(columns=keep).drop_duplicates("uid"),
                on="uid", how="left",
            )

    http_path = _first_existing(zeek_dir, "http")
    if http_path:
        http = read_zeek_log(http_path)
        if not http.empty and "uid" in http:
            keep = {"uid": "uid"}
            for src, dst in (("host", "http_host"), ("ja4h", "ja4h")):
                if src in http.columns:
                    keep[src] = dst
            frame = frame.merge(
                http[list(keep)].rename(columns=keep).drop_duplicates("uid"),
                on="uid", how="left",
            )

    x509_path = _first_existing(zeek_dir, "x509")
    if x509_path:
        x509 = read_zeek_log(x509_path)
        if not x509.empty and "ja4x" in x509.columns and "uid" in x509.columns:
            frame = frame.merge(
                x509[["uid", "ja4x"]].drop_duplicates("uid"), on="uid", how="left"
            )

    # JA4 sub-parts
    if "ja4" in frame.columns:
        frame = pd.concat([frame, _split_ja4(frame["ja4"])], axis=1)

    # -- session/beaconing --------------------------------------------------
    session = derive_session_features(frame)
    frame = frame.merge(session, on=["src_ip", "dst_ip"], how="left")

    # -- labels -------------------------------------------------------------
    frame["capture"] = capture
    if label_file:
        mapping = pd.read_csv(label_file)
        if not {"uid", "label"} <= set(mapping.columns):
            raise ValueError("--label-file needs at least 'uid' and 'label' columns")
        if "family" not in mapping.columns:
            mapping["family"] = family
        frame = frame.merge(mapping[["uid", "label", "family"]], on="uid", how="left")
        # Unlabelled flows in CTU-13 are background traffic: benign by convention,
        # and this convention is exactly the sort of thing DECISIONS.md exists for.
        frame["label"] = frame["label"].fillna(0).astype(int)
        frame["family"] = frame["family"].fillna("benign")
    else:
        frame["label"] = int(label)
        frame["family"] = family if label else "benign"

    for feature in F.SCHEMA:
        if feature.name not in frame.columns:
            frame[feature.name] = np.nan

    frame = frame[[f.name for f in F.SCHEMA]]
    F.validate_frame(frame.columns)
    return frame


def extract_to_parquet(zeek_dir: str | Path, out: str | Path, **kwargs) -> Path:
    frame = extract(zeek_dir, **kwargs)
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        frame.to_parquet(out, index=False)
    except (ImportError, ValueError):
        out = out.with_suffix(".csv")
        frame.to_csv(out, index=False)
        log.warning("pyarrow unavailable; wrote CSV to %s instead", out)
    log.info("Wrote %d flows (%d malicious) to %s",
             len(frame), int(frame["label"].sum()), out)
    return out


def combine(paths: list[str | Path]) -> pd.DataFrame:
    """Concatenate per-capture feature tables into the modelling corpus."""
    frames = []
    for path in paths:
        path = Path(path)
        frame = (pd.read_parquet(path) if path.suffix == ".parquet"
                 else pd.read_csv(path))
        frames.append(frame)
    combined = pd.concat(frames, ignore_index=True)
    F.validate_frame(combined.columns)
    return combined
