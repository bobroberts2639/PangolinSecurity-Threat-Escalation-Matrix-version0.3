"""CTU-13 label adapter.

CTU-13 ships bidirectional NetFlow (`.binetflow`, Argus-derived CSV) alongside
the PCAPs, with per-flow manual labels. Zeek reads the PCAP and produces its own
connection records keyed by `uid`. Those two things do not share an identifier,
so the labels have to be *aligned* rather than merged -- and how well that
alignment works is itself a number you need to report.

Three traps this module exists to handle:

1. **Scenario is not family.** Scenarios 1, 2 and 9 are all Neris; 3, 4, 10 and
   11 are all Rbot; 5 and 13 are both Virut. Treating scenario as the split unit
   would put Neris on both sides of a supposedly family-disjoint split -- exactly
   the leak the whole design is built to prevent. `check_family_collisions`
   refuses to let that pass quietly.

2. **Background is not benign.** CTU-13's third label class is unverified
   traffic, not confirmed-clean traffic. Counting it as benign inflates the
   negative class with flows nobody checked and flatters your false-positive
   rate. Default here is to EXCLUDE it; `background='benign'` is available but
   records the choice.

3. **Alignment is lossy.** Argus flow aggregation and Zeek connection
   boundaries do not agree exactly. `align_to_zeek` reports the match rate, and
   a low rate invalidates downstream results rather than merely degrading them.

Usage
-----
    # 1. Run Zeek over the scenario PCAP first
    zeek -r botnet-capture-20110810-neris.pcap

    # 2. Build a uid->label file from the binetflow
    python -m tiresias.cli ctu13-labels \\
        --binetflow capture20110810.binetflow \\
        --zeek-dir data/zeek/ctu13-01 --scenario 1 \\
        --out data/labels/ctu13-01.csv

    # 3. Extract features using it
    python -m tiresias.cli extract --zeek-dir data/zeek/ctu13-01 \\
        --capture ctu13-01 --label-file data/labels/ctu13-01.csv \\
        --out data/features/ctu13-01.parquet
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

from .zeek_extract import read_zeek_log, _first_existing

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Scenario -> family
# ---------------------------------------------------------------------------

#: The CTU-13 scenario table (Garcia et al., 2014).
#:
#: SOURCE / VERIFICATION. The dataset page is
#: https://www.stratosphereips.org/datasets-ctu13 -- but note that the malware
#: names live in "Table 3", which the page serves as a JPEG, not as text. So the
#: page confirms the scenario COUNT and the capture-directory mapping below, and
#: you have to read the image (or the paper) for the family names themselves.
#:
#: Authoritative text source: Garcia, Grill, Stiborek & Zunino, "An empirical
#: comparison of botnet detection methods", Computers & Security 45 (2014)
#: 100-123, https://doi.org/10.1016/j.cose.2014.05.011
#:
#: A wrong family label here corrupts the split silently -- the worst failure
#: mode available, because everything downstream still looks fine.
SCENARIO_FAMILY: dict[int, str] = {
    1: "neris",
    2: "neris",
    3: "rbot",
    4: "rbot",
    5: "virut",
    6: "menti",
    7: "sogou",
    8: "murlo",
    9: "neris",
    10: "rbot",
    11: "rbot",
    12: "nsis.ay",
    13: "virut",
}

#: Which scenarios share a family. Kept explicit because this is the trap.
FAMILY_SCENARIOS: dict[str, list[int]] = {}
for _scenario, _family in SCENARIO_FAMILY.items():
    FAMILY_SCENARIOS.setdefault(_family, []).append(_scenario)


#: Scenario number -> MCFP capture directory number. **These do not match.**
#:
#: The Stratosphere page lists scenario 1 as `CTU-Malware-Capture-Botnet-42`,
#: scenario 2 as `-43`, and so on through scenario 13 as `-54`. So a directory
#: named `...-42` is scenario **1**, not scenario 42. Inferring the scenario from
#: a trailing number in the directory name -- the obvious thing to do, and what an
#: earlier version of the Makefile did -- reads 42 and either errors out or, if
#: someone "helpfully" extends the family table, silently attaches the wrong
#: family to the whole capture.
SCENARIO_CAPTURE: dict[int, int] = {n: n + 41 for n in range(1, 14)}
CAPTURE_SCENARIO: dict[int, int] = {v: k for k, v in SCENARIO_CAPTURE.items()}


def scenario_from_capture_name(name: str) -> int | None:
    """Resolve a scenario number from an MCFP capture directory name.

    Understands `CTU-Malware-Capture-Botnet-42` (capture numbering, -> 1) and
    falls back to a bare 1-13 for directories you named yourself.
    """
    match = re.search(r"Botnet-(\d+)", name, re.IGNORECASE)
    if match:
        capture = int(match.group(1))
        if capture in CAPTURE_SCENARIO:
            return CAPTURE_SCENARIO[capture]
        if capture in SCENARIO_FAMILY:
            # Ambiguous only for 1-13, which are not valid capture numbers.
            return capture
        return None
    trailing = re.search(r"(\d+)\s*$", name)
    if trailing:
        value = int(trailing.group(1))
        if value in CAPTURE_SCENARIO:
            return CAPTURE_SCENARIO[value]
        if value in SCENARIO_FAMILY:
            return value
    return None


def check_family_collisions(scenarios: list[int]) -> str:
    """Warn when the selected scenarios contain repeated families.

    Not an error -- using several Neris scenarios is fine and desirable. The
    danger is only if they are then treated as distinct families at split time,
    so this makes the grouping visible before that happens.
    """
    families: dict[str, list[int]] = {}
    for scenario in scenarios:
        family = SCENARIO_FAMILY.get(scenario, f"unknown-{scenario}")
        families.setdefault(family, []).append(scenario)

    lines = ["Scenario -> family grouping:"]
    collisions = False
    for family, group in sorted(families.items()):
        marker = "  <-- SAME FAMILY" if len(group) > 1 else ""
        if len(group) > 1:
            collisions = True
        lines.append(f"  {family:10s} scenarios {group}{marker}")

    if collisions:
        lines.append(
            "\n  These scenarios share a family. The splitter assigns whole "
            "FAMILIES to folds, so they will correctly land on the same side. "
            "Do not substitute scenario for family anywhere -- that would put "
            "the same malware on both sides of a 'family-disjoint' split."
        )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# binetflow parsing
# ---------------------------------------------------------------------------

BINETFLOW_COLUMNS = (
    "StartTime", "Dur", "Proto", "SrcAddr", "Sport", "Dir", "DstAddr",
    "Dport", "State", "sTos", "dTos", "TotPkts", "TotBytes", "SrcBytes", "Label",
)


def load_binetflow(path: str | Path) -> pd.DataFrame:
    """Read a CTU-13 `.binetflow` file and derive label + class.

    Note the two formats in circulation. The big `CTU-13-Dataset.tar.bz2` ships
    CSV `.binetflow` files, which is what this reads. The per-capture
    directories ship `.biargus`, which is *binary Argus*, not CSV -- convert it
    first:

        ra -r capture.biargus -c , -n -s \\
           stime,dur,proto,saddr,sport,dir,daddr,dport,state,\\
           stos,dtos,pkts,bytes,sbytes,label > capture.binetflow
    """
    path = Path(path)
    if path.suffix.lower() == ".biargus":
        raise ValueError(
            f"{path} is binary Argus data, not CSV. Convert it with `ra` first "
            "(see the docstring for the exact field list), or use the CSV "
            ".binetflow files from CTU-13-Dataset.tar.bz2."
        )
    frame = pd.read_csv(path, low_memory=False)
    frame.columns = [c.strip() for c in frame.columns]

    missing = [c for c in ("StartTime", "SrcAddr", "DstAddr", "Label")
               if c not in frame.columns]
    if missing:
        raise ValueError(
            f"{path} does not look like a CTU-13 binetflow: missing {missing}. "
            f"Expected columns {BINETFLOW_COLUMNS}"
        )

    label = frame["Label"].astype(str)
    # Labels look like 'flow=From-Botnet-V42-TCP-Established' /
    # 'flow=Background-...' / 'flow=From-Normal-V42-...'
    frame["ctu_class"] = np.select(
        [
            label.str.contains("Botnet", case=False, na=False),
            label.str.contains("Normal", case=False, na=False),
            label.str.contains("Background", case=False, na=False),
        ],
        ["botnet", "normal", "background"],
        default="unknown",
    )

    frame["start"] = pd.to_datetime(frame["StartTime"], errors="coerce")
    frame["proto_l"] = frame["Proto"].astype(str).str.lower().str.strip()
    for col in ("SrcAddr", "DstAddr"):
        frame[col] = frame[col].astype(str).str.strip()
    for col in ("Sport", "Dport"):
        # Ports are occasionally hex (e.g. '0x0303') in ICMP rows.
        frame[col + "_n"] = pd.to_numeric(
            frame.get(col), errors="coerce"
        ).astype("Int64")

    counts = frame["ctu_class"].value_counts().to_dict()
    log.info("Loaded %d binetflow rows: %s", len(frame), counts)
    return frame


# ---------------------------------------------------------------------------
# Alignment
# ---------------------------------------------------------------------------

@dataclass
class AlignmentReport:
    zeek_flows: int
    matched: int
    match_rate: float
    botnet: int
    normal: int
    background: int
    unmatched: int
    tolerance_seconds: float
    background_policy: str
    tz_offset_applied_hours: float = 0.0

    def summary(self) -> str:
        lines = [
            f"CTU-13 label alignment: {self.matched}/{self.zeek_flows} Zeek flows "
            f"matched a binetflow record ({self.match_rate:.1%}) "
            f"at +/-{self.tolerance_seconds}s",
            f"    botnet={self.botnet}  normal={self.normal}  "
            f"background={self.background}  unmatched={self.unmatched}",
            f"    background policy: {self.background_policy}",
            f"    timezone offset applied: {self.tz_offset_applied_hours:+.1f} h",
        ]
        if self.match_rate < 0.5:
            lines.append(
                "\n    WARNING: under half of Zeek flows could be matched. Argus and "
                "Zeek disagree on flow boundaries this badly only when something is "
                "wrong -- wrong binetflow for this PCAP, a timezone offset in "
                "StartTime, or truncated capture. Do NOT interpret downstream "
                "results until this is above ~80%."
            )
        elif self.match_rate < 0.8:
            lines.append(
                "\n    NOTE: match rate is mediocre. Unmatched flows are dropped, so "
                "the corpus is a biased subset of the capture. Record this in "
                "DECISIONS.md and quote the rate alongside any result."
            )
        return "\n".join(lines)


def align_to_zeek(
    binetflow: pd.DataFrame,
    zeek_dir: str | Path,
    *,
    scenario: int | None = None,
    family: str | None = None,
    tolerance_seconds: float = 2.0,
    background: str = "exclude",
    tz_offset_hours: float = 0.0,
    auto_tz: bool = True,
) -> tuple[pd.DataFrame, AlignmentReport]:
    """Produce a uid -> (label, family) table by 5-tuple + time-window join.

    Parameters
    ----------
    background
        'exclude' (default) drops CTU-13 background flows entirely.
        'benign' counts them as negatives -- available, but it inflates the
        negative class with unverified traffic and flatters the false-positive
        rate, so the choice is recorded in the report.
    tolerance_seconds
        Argus and Zeek time-stamp flow starts slightly differently. Two seconds
        is generous enough for the join without matching unrelated reconnections
        to the same host.
    """
    if background not in {"exclude", "benign"}:
        raise ValueError("background must be 'exclude' or 'benign'")

    if family is None:
        if scenario is None:
            raise ValueError("Provide either scenario= or family=")
        family = SCENARIO_FAMILY.get(scenario)
        if family is None:
            raise ValueError(
                f"Scenario {scenario} not in the known table {sorted(SCENARIO_FAMILY)}. "
                "Pass family= explicitly."
            )

    conn_path = _first_existing(Path(zeek_dir), "conn")
    if conn_path is None:
        raise FileNotFoundError(f"No conn.log in {zeek_dir}")
    conn = read_zeek_log(conn_path)

    zeek = pd.DataFrame(
        {
            "uid": conn["uid"].astype(str),
            "ts": pd.to_numeric(conn["ts"], errors="coerce"),
            "src": conn["id.orig_h"].astype(str).str.strip(),
            "dst": conn["id.resp_h"].astype(str).str.strip(),
            "sport": pd.to_numeric(conn["id.orig_p"], errors="coerce").astype("Int64"),
            "dport": pd.to_numeric(conn["id.resp_p"], errors="coerce").astype("Int64"),
            "proto": conn["proto"].astype(str).str.lower().str.strip(),
        }
    )

    flows = binetflow.dropna(subset=["start"]).copy()
    # binetflow StartTime is a NAIVE local timestamp (CTU captured in Prague,
    # so CEST in August 2011); Zeek `ts` is epoch seconds in UTC. Treating the
    # former as UTC silently shifts everything by the offset and drops the match
    # rate to ~0 -- which looks like a data problem rather than a timezone one.
    flows["ts"] = flows["start"].astype("int64") / 1e9 - tz_offset_hours * 3600.0

    if auto_tz and len(flows) and len(zeek):
        # Estimate the offset from the medians and snap to the nearest half hour.
        # Whole-hour errors dominate here, and guessing wrong is harmless: the
        # match rate is reported either way, so a bad guess shows up immediately.
        raw_gap = float(zeek["ts"].median() - flows["ts"].median())
        snapped = round(raw_gap / 1800.0) * 1800.0
        if abs(snapped) >= 1800.0:
            log.warning(
                "Zeek and binetflow timestamps differ by ~%.1f h; applying that "
                "offset automatically. Pass tz_offset_hours= to override.",
                snapped / 3600.0,
            )
            flows["ts"] = flows["ts"] + snapped
            tz_offset_hours -= snapped / 3600.0

    key = ["src", "dst", "sport", "dport", "proto"]
    flows = flows.rename(
        columns={
            "SrcAddr": "src", "DstAddr": "dst",
            "Sport_n": "sport", "Dport_n": "dport", "proto_l": "proto",
        }
    )[key + ["ts", "ctu_class"]]

    # merge_asof needs both sides sorted by the time key, matched within groups.
    zeek_sorted = zeek.sort_values("ts")
    flows_sorted = flows.sort_values("ts")

    merged = pd.merge_asof(
        zeek_sorted,
        flows_sorted,
        on="ts",
        by=key,
        tolerance=tolerance_seconds,
        direction="nearest",
    )

    matched = merged["ctu_class"].notna()
    class_counts = merged.loc[matched, "ctu_class"].value_counts().to_dict()

    out = merged.loc[matched, ["uid", "ctu_class"]].copy()
    if background == "exclude":
        out = out[out["ctu_class"] != "background"]
    out["label"] = (out["ctu_class"] == "botnet").astype(int)
    out["family"] = np.where(out["label"] == 1, family, "benign")

    report = AlignmentReport(
        zeek_flows=int(len(zeek)),
        matched=int(matched.sum()),
        match_rate=float(matched.mean()) if len(zeek) else 0.0,
        botnet=int(class_counts.get("botnet", 0)),
        normal=int(class_counts.get("normal", 0)),
        background=int(class_counts.get("background", 0)),
        unmatched=int((~matched).sum()),
        tolerance_seconds=tolerance_seconds,
        background_policy=(
            "excluded (unverified traffic, not confirmed benign)"
            if background == "exclude"
            else "counted as benign -- RECORD THIS, it flatters the FP rate"
        ),
        tz_offset_applied_hours=float(tz_offset_hours),
    )
    return out[["uid", "label", "family"]], report


def write_label_file(
    binetflow_path: str | Path,
    zeek_dir: str | Path,
    out: str | Path,
    **kwargs,
) -> tuple[Path, AlignmentReport]:
    """End-to-end: binetflow + Zeek dir -> label CSV for `extract --label-file`."""
    flows = load_binetflow(binetflow_path)
    labels, report = align_to_zeek(flows, zeek_dir, **kwargs)
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    labels.to_csv(out, index=False)
    log.info("Wrote %d labels to %s", len(labels), out)
    return out, report
