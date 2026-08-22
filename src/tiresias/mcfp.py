"""Malware Capture Facility Project — capture discovery and family attribution.

MCFP is the Stratosphere sister project to CTU-13: hundreds of individual malware
captures, far more recent and far more family-diverse. It is what gives the
family-disjoint split enough distinct families to mean anything, and it partially
answers CTU-13's 2011 problem.

The hard part is not downloading. It is **attribution** — and there is a trap in
it serious enough to be the reason this module exists.

The trap
--------
MCFP capture directories are named things like `CTU-Malware-Capture-Botnet-45`.
The number is a capture ID, not a family. If you cannot attribute a capture to a
family and you label it `unknown`, then every unattributed capture shares a
family label — and the splitter, which assigns whole families to folds, will
treat those dozens of unrelated malware samples as ONE coherent family and put
them all on one side. That produces a test set that looks well-populated and is
actually meaningless, and nothing downstream will complain.

So: **unattributed captures are excluded, not labelled `unknown`.**
`manifest_is_usable` enforces this, and the CLI exits non-zero if you ignore it.

Attribution precedence
----------------------
1. An explicit override you supply (always wins; record it in DECISIONS.md).
2. MalwareBazaar `signature` looked up by the capture's sample hash.
3. A family name appearing in the capture directory name or its README.
4. Nothing → excluded.

Every row records which of these produced the label, so a reviewer can see how
much of the corpus rests on the weakest source.

Network
-------
This module does no network I/O itself. It parses pages and files you have
already fetched, which keeps the logic testable offline and keeps the download
step under your control. `fetch_plan` prints the exact curl commands.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path

import pandas as pd

log = logging.getLogger(__name__)

MCFP_BASE = "https://mcfp.felk.cvut.cz/publicDatasets/"

#: Families seen in MCFP/CTU naming. Not exhaustive -- a miss means "excluded",
#: which is the safe direction, not a silently wrong label.
KNOWN_FAMILIES = (
    "neris", "rbot", "virut", "menti", "sogou", "murlo", "nsis",
    "emotet", "trickbot", "dridex", "qakbot", "qbot", "bazarloader",
    "zeus", "citadel", "conficker", "cutwail", "kelihos", "necurs",
    "miuref", "geodo", "htbot", "papras", "sality", "tinba", "dorkbot",
    "wannacry", "cryptowall", "locky", "cerber", "gozi", "ursnif",
    "adload", "artemis", "downadup", "expiro", "ircbot", "simda",
    "trickster", "upatre", "vobfus", "yakes", "zbot",
)

_HREF = re.compile(r'href="([^"?][^"]*)"', re.IGNORECASE)
_HASHES = {
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
}


# ---------------------------------------------------------------------------
# Index parsing
# ---------------------------------------------------------------------------

def parse_index(html: str, *, pattern: str = r"CTU-") -> list[str]:
    """Capture directory names from an Apache autoindex page."""
    names: list[str] = []
    for href in _HREF.findall(html):
        if not href.endswith("/"):
            continue
        name = href.rstrip("/").split("/")[-1]
        if name in {"..", "."} or not name:
            continue
        if re.search(pattern, name, re.IGNORECASE):
            names.append(name)
    return sorted(dict.fromkeys(names))


def parse_capture_page(html: str) -> dict[str, list[str]]:
    """Files in one capture directory, bucketed by kind."""
    files = [h for h in _HREF.findall(html) if not h.endswith("/")]
    buckets: dict[str, list[str]] = {"pcap": [], "binetflow": [], "text": [], "other": []}
    for name in files:
        lower = name.lower()
        if lower.endswith((".pcap", ".pcapng", ".pcap.gz")):
            buckets["pcap"].append(name)
        elif lower.endswith((".binetflow", ".netflow", ".labeled")):
            buckets["binetflow"].append(name)
        elif lower.endswith((".txt", ".md", ".html", ".json")) or "readme" in lower:
            buckets["text"].append(name)
        else:
            buckets["other"].append(name)
    return buckets


def extract_hashes(text: str) -> dict[str, str]:
    """Pull the sample hashes out of a capture's README / filenames.

    Longest-first so a SHA-256 is not mistaken for a run of MD5s.
    """
    found: dict[str, str] = {}
    for kind, pattern in _HASHES.items():
        matches = pattern.findall(text)
        if matches:
            # Deduplicate while preserving order; take the first.
            found[kind] = matches[0].lower()
    # A sha256 contains no valid sha1/md5 substring under \b anchoring, but a
    # filename listing several hashes can still produce spurious shorter hits;
    # prefer the strongest available and drop the rest if they overlap it.
    if "sha256" in found:
        strong = found["sha256"]
        for weaker in ("sha1", "md5"):
            if weaker in found and found[weaker] in strong:
                found.pop(weaker)
    return found


# ---------------------------------------------------------------------------
# Attribution
# ---------------------------------------------------------------------------

def family_from_text(text: str) -> str | None:
    """Match a known family name in a directory name or README."""
    lowered = text.lower()
    for family in KNOWN_FAMILIES:
        if re.search(rf"\b{re.escape(family)}\b", lowered):
            return family
    return None


def family_from_malwarebazaar(payload: dict | None) -> str | None:
    """Read the `signature` field out of a MalwareBazaar `get_info` response.

    MalwareBazaar returns query_status='ok' with a `data` list; `signature` is
    the family and is frequently null, which is why this returns None often and
    why the directory-name fallback exists.
    """
    if not payload or payload.get("query_status") != "ok":
        return None
    data = payload.get("data") or []
    if not data:
        return None
    signature = (data[0] or {}).get("signature")
    if not signature or str(signature).strip().lower() in {"none", "null", "unknown"}:
        return None
    return str(signature).strip().lower()


def load_attribution(path: str | Path | None) -> dict[str, dict]:
    """Load a cached hash -> MalwareBazaar response map, or overrides.

    Accepts either `{hash: <malwarebazaar response>}` or
    `{capture_name: {"family": "emotet"}}` -- the second is how you record a
    manual override.
    """
    if not path:
        return {}
    path = Path(path)
    if not path.exists():
        log.warning("Attribution file %s not found; continuing without it", path)
        return {}
    return json.loads(path.read_text())


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------

def build_manifest(
    index_html: str,
    *,
    capture_pages: dict[str, str] | None = None,
    attribution_path: str | Path | None = None,
    limit: int | None = None,
    base_url: str = MCFP_BASE,
) -> pd.DataFrame:
    """Build the capture manifest: one row per capture, with family + source."""
    captures = parse_index(index_html)
    if limit:
        captures = captures[:limit]
    capture_pages = capture_pages or {}
    attribution = load_attribution(attribution_path)

    rows = []
    for name in captures:
        page = capture_pages.get(name, "")
        buckets = parse_capture_page(page) if page else {
            "pcap": [], "binetflow": [], "text": [], "other": []
        }
        hashes = extract_hashes(page + " " + name) if page else extract_hashes(name)

        family, source = None, "none"

        # 1. explicit override, keyed by capture name
        override = attribution.get(name)
        if isinstance(override, dict) and override.get("family"):
            family, source = str(override["family"]).lower(), "override"

        # 2. MalwareBazaar by hash
        if family is None:
            for kind in ("sha256", "sha1", "md5"):
                digest = hashes.get(kind)
                if digest and digest in attribution:
                    family = family_from_malwarebazaar(attribution[digest])
                    if family:
                        source = f"malwarebazaar:{kind}"
                        break

        # 3. name / README
        if family is None:
            family = family_from_text(name + " " + page)
            if family:
                source = "capture-name"

        rows.append(
            {
                "capture": name,
                "url": f"{base_url}{name}/",
                "pcap": buckets["pcap"][0] if buckets["pcap"] else "",
                "n_pcap": len(buckets["pcap"]),
                "binetflow": buckets["binetflow"][0] if buckets["binetflow"] else "",
                "sha256": hashes.get("sha256", ""),
                "md5": hashes.get("md5", ""),
                "family": family or "",
                "family_source": source,
                "usable": bool(family) and bool(buckets["pcap"] or not page),
            }
        )

    return pd.DataFrame(rows)


def manifest_is_usable(manifest: pd.DataFrame, *, min_families: int = 7) -> bool:
    """Is this manifest safe to build a family-disjoint split from?"""
    usable = manifest[manifest["usable"]]
    return usable["family"].nunique() >= min_families


def format_manifest_report(manifest: pd.DataFrame, *, min_families: int = 7) -> str:
    total = len(manifest)
    usable = manifest[manifest["usable"]]
    excluded = manifest[~manifest["usable"]]
    families = usable["family"].value_counts()

    lines = [
        f"MCFP manifest: {total} captures discovered, {len(usable)} usable, "
        f"{len(excluded)} excluded.",
        "",
        "Attribution source breakdown:",
    ]
    for source, count in usable["family_source"].value_counts().items():
        lines.append(f"  {source:24s} {count}")

    weak = int((usable["family_source"] == "capture-name").sum())
    if weak and len(usable):
        lines.append(
            f"\n  {weak}/{len(usable)} labels ({weak / len(usable):.0%}) come from the "
            "capture NAME, the weakest source. Spot-check a few against "
            "MalwareBazaar before these drive a split."
        )

    lines += ["", f"Families found: {len(families)}"]
    for family, count in families.items():
        lines.append(f"  {family:20s} {count} capture(s)")

    if len(excluded):
        lines += [
            "",
            f"EXCLUDED ({len(excluded)}) — no family could be attributed:",
            "  " + ", ".join(excluded["capture"].head(12).tolist())
            + (" ..." if len(excluded) > 12 else ""),
            "",
            "  These are excluded rather than labelled 'unknown' ON PURPOSE. A shared",
            "  'unknown' label would make the splitter treat dozens of unrelated",
            "  samples as ONE family and put them all on one side of the split — a",
            "  test set that looks well-populated and means nothing. To recover them,",
            "  add hashes to the attribution file or set an explicit override.",
        ]

    if not manifest_is_usable(manifest, min_families=min_families):
        lines += [
            "",
            f"NOT USABLE: fewer than {min_families} distinct families. A "
            "family-disjoint split needs enough families to hold several out and "
            "still have several left to train on. Pull more captures.",
        ]
    return "\n".join(lines)


def fetch_plan(manifest: pd.DataFrame, dest: str = "data/pcap") -> str:
    """The exact commands to download the usable captures.

    Printed rather than executed: the download is large, restartable, and yours
    to schedule.
    """
    lines = [
        f"mkdir -p {dest}",
        "# MCFP captures. Resume-friendly (-C -); be polite with --limit-rate.",
    ]
    for _, row in manifest[manifest["usable"]].iterrows():
        if not row["pcap"]:
            continue
        lines.append(
            f'curl -C - --limit-rate 5M -o "{dest}/{row["capture"]}.pcap" '
            f'"{row["url"]}{row["pcap"]}"'
        )
    lines.append("")
    lines.append("# Then: make zeek && make features")
    return "\n".join(lines)


def malwarebazaar_lookup_plan(manifest: pd.DataFrame, out: str = "data/attribution.json") -> str:
    """Commands to attribute unlabelled captures via MalwareBazaar."""
    need = manifest[(~manifest["usable"]) & (manifest["sha256"] != "")]
    if need.empty:
        return "# No unattributed captures with a sha256 to look up."
    lines = [
        "# Free Auth-Key: https://auth.abuse.ch/   export ABUSECH_KEY=...",
        f"# Merge the responses into {out} keyed by hash, then re-run mcfp.",
    ]
    for _, row in need.iterrows():
        lines.append(
            f'curl -s -H "Auth-Key: $ABUSECH_KEY" -d "query=get_info&hash={row["sha256"]}" '
            f'https://mb-api.abuse.ch/api/v1/   # {row["capture"]}'
        )
    return "\n".join(lines)
