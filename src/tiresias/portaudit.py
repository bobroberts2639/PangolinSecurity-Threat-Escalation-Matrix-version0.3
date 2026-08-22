"""Is `dst_port` behaviour, or is it infrastructure?

This is the one genuinely ambiguous feature in the schema, and the ablation's
credibility depends on getting it right. Two readings, both defensible:

* **Behavioural.** The port reflects the malware's *protocol choice* -- IRC on
  6667, HTTP on 80, TLS on 443. That is a property of the family, not of any
  particular server, and stripping it would throw away real signal.

* **Infrastructure.** A C2 endpoint is an `ip:port` pair, not an IP. Malware that
  phones home to `185.10.20.30:8443` is identified by both halves.

The tiebreaker is not a matter of taste: **the threat-intel feeds you are
benchmarking against settle it.** Feodo Tracker's blocklist columns are
`dst_ip, dst_port`. ThreatFox encodes C2 IOCs as `ip:port`. The industry that
publishes indicators treats the port as part of the indicator. If `dst_port`
survives the ablation, the ablated arm keeps half of exactly the thing the
ablation exists to strip out.

And the cost of dropping it is small, because the *behavioural* content of the
port -- which protocol the malware chose -- is already carried by Zeek's
`service` field, which sits in the PROTOCOL group and survives the ablation.
So dropping the numeric port removes an identity leak while keeping the protocol
signal.

Hence the default is to drop. This module exists so you can check that reasoning
against your actual corpus rather than taking it on faith, and so the number ends
up in DECISIONS.md.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict, field

import numpy as np
import pandas as pd


@dataclass
class FamilyPortStat:
    family: str
    n_flows: int
    top_port: str
    top_share: float
    n_distinct_ports: int
    top_port_is_wellknown: bool


@dataclass
class PortAudit:
    families: list[FamilyPortStat]
    mean_top_share: float
    port_family_nmi: float
    malicious_only_ports: list[str]
    shared_with_benign_share: float
    recommendation: str
    rationale: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


WELL_KNOWN = {"80", "443", "53", "25", "22", "21", "110", "143", "993", "995", "587"}


def _normalised_mutual_information(a: pd.Series, b: pd.Series) -> float:
    """NMI between two categorical series, in [0, 1].

    Measures how much knowing the port tells you about the family. High values
    mean the port is effectively a family fingerprint -- which is the
    infrastructure reading.
    """
    a = a.astype(str).fillna("?")
    b = b.astype(str).fillna("?")
    joint = pd.crosstab(a, b).to_numpy(dtype=float)
    total = joint.sum()
    if total <= 0:
        return 0.0
    pij = joint / total
    pi = pij.sum(axis=1, keepdims=True)
    pj = pij.sum(axis=0, keepdims=True)

    with np.errstate(divide="ignore", invalid="ignore"):
        terms = pij * np.log(pij / (pi * pj))
    mutual = np.nansum(np.where(pij > 0, terms, 0.0))

    def entropy(p: np.ndarray) -> float:
        p = p[p > 0]
        return float(-(p * np.log(p)).sum())

    h_a, h_b = entropy(pi.ravel()), entropy(pj.ravel())
    denominator = np.sqrt(h_a * h_b)
    if denominator <= 1e-12:
        return 0.0
    return float(np.clip(mutual / denominator, 0.0, 1.0))


def audit_ports(
    frame: pd.DataFrame,
    *,
    concentration_threshold: float = 0.80,
    nmi_threshold: float = 0.30,
) -> PortAudit:
    """Measure how much `dst_port` behaves like a family identifier."""
    if "dst_port" not in frame.columns:
        raise ValueError("Frame has no dst_port column")

    malicious = frame[frame["label"] == 1]
    benign = frame[frame["label"] == 0]
    if malicious.empty:
        raise ValueError("No malicious flows to audit")

    stats: list[FamilyPortStat] = []
    for family, group in malicious.groupby("family"):
        ports = group["dst_port"].astype(str)
        counts = ports.value_counts()
        if counts.empty:
            continue
        stats.append(
            FamilyPortStat(
                family=str(family),
                n_flows=int(len(group)),
                top_port=str(counts.index[0]),
                top_share=float(counts.iloc[0] / len(group)),
                n_distinct_ports=int(counts.size),
                top_port_is_wellknown=str(counts.index[0]) in WELL_KNOWN,
            )
        )

    mean_top_share = float(np.mean([s.top_share for s in stats])) if stats else 0.0
    nmi = _normalised_mutual_information(
        malicious["dst_port"], malicious["family"]
    )

    mal_ports = set(malicious["dst_port"].astype(str))
    ben_ports = set(benign["dst_port"].astype(str)) if not benign.empty else set()
    malicious_only = sorted(mal_ports - ben_ports)
    shared = malicious["dst_port"].astype(str).isin(ben_ports)
    shared_share = float(shared.mean()) if len(shared) else 0.0

    rationale: list[str] = []
    identity_like = mean_top_share >= concentration_threshold and nmi >= nmi_threshold

    rationale.append(
        f"Mean dominant-port share across families is {mean_top_share:.1%} "
        f"(threshold {concentration_threshold:.0%}); port->family NMI is "
        f"{nmi:.3f} (threshold {nmi_threshold:.2f})."
    )
    if identity_like:
        rationale.append(
            "Ports are both concentrated within families and distinctive across "
            "them, so dst_port functions as a family fingerprint here. That is "
            "the infrastructure reading, and it is measured, not assumed."
        )
    else:
        rationale.append(
            "Ports are not strongly family-distinctive in this corpus, so the "
            "protocol-choice reading is plausible on the data alone."
        )

    rationale.append(
        f"{shared_share:.1%} of malicious flows use a port that also appears in "
        f"benign traffic; {len(malicious_only)} port(s) appear only in malicious "
        "traffic."
    )
    rationale.append(
        "Independent of the numbers: Feodo Tracker publishes IOCs as "
        "(dst_ip, dst_port) and ThreatFox encodes C2 as ip:port. The feeds this "
        "project benchmarks against treat the port as part of the indicator, so "
        "keeping it would leave half the C2 endpoint inside the 'behaviour only' "
        "arm."
    )
    rationale.append(
        "The behavioural content of the port -- protocol choice -- is already "
        "carried by Zeek's `service` field, which survives the ablation. Dropping "
        "the numeric port therefore costs little and removes a real leak."
    )

    recommendation = "DROP"  # see module docstring; the IOC argument is decisive
    if not identity_like:
        rationale.append(
            "RECOMMENDATION: still DROP. The corpus evidence is weaker here, but "
            "the indicator-format argument holds regardless, and the ablated "
            "number is the one the whole programme rests on -- when in doubt, "
            "strip more rather than less."
        )
    else:
        rationale.append(
            "RECOMMENDATION: DROP, and the corpus evidence agrees with the "
            "indicator-format argument."
        )

    return PortAudit(
        families=stats,
        mean_top_share=mean_top_share,
        port_family_nmi=nmi,
        malicious_only_ports=malicious_only[:20],
        shared_with_benign_share=shared_share,
        recommendation=recommendation,
        rationale=rationale,
    )


def format_port_audit(audit: PortAudit) -> str:
    lines = [
        "=" * 74,
        "dst_port audit -- behaviour or infrastructure?",
        "=" * 74,
        "",
        f"{'family':24s} {'flows':>8s} {'top port':>9s} {'share':>8s} {'ports':>7s}",
        "-" * 74,
    ]
    for stat in sorted(audit.families, key=lambda s: -s.top_share):
        marker = " *" if stat.top_port_is_wellknown else ""
        lines.append(
            f"{stat.family:24s} {stat.n_flows:8d} {stat.top_port:>9s} "
            f"{stat.top_share:7.1%} {stat.n_distinct_ports:7d}{marker}"
        )
    lines += [
        "-" * 74,
        "* dominant port is a well-known service port",
        "",
        f"Mean dominant-port share : {audit.mean_top_share:.1%}",
        f"port -> family NMI       : {audit.port_family_nmi:.3f}",
        f"Ports shared with benign : {audit.shared_with_benign_share:.1%} of "
        "malicious flows",
        "",
        f"RECOMMENDATION: {audit.recommendation} dst_port from the ablated arm "
        f"(--drop-port is the default; --keep-port overrides)",
        "",
    ]
    for item in audit.rationale:
        lines.append(f"  * {item}")
    lines.append("")
    lines.append("Record whichever way you go in DECISIONS.md, with this output.")
    return "\n".join(lines)
