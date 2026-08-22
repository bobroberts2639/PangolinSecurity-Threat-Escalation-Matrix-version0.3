"""Feature schema and group tagging for Project Tiresias / ARGUS.

The single most important idea in this module is that every feature carries a
*group tag*. The destination-IP ablation is then not a hand-edited column list
that drifts out of sync with the featurizer -- it is a declarative filter over
tags. That matters because the ablation is the experiment the whole of Phase 1
rests on, and the classic way to get a falsely reassuring ablation result is to
leave one destination-identifying column in by accident.

Groups
------
DST_IDENTITY   Anything that identifies *which server* was contacted, directly
               or by proxy. Stripped by the ablation. This includes server-side
               and certificate-derived fingerprints (JA4S, JA4TS, JA4X): they
               fingerprint the server, not the malware's behaviour, so leaving
               them in would let infrastructure back in through a side door.
DST_PORT       Held separately because it is genuinely ambiguous -- sometimes a
               family's protocol choice (behavioural), sometimes a one-server
               tell (identity). Configurable; whichever way you decide, the
               decision is recorded in the run manifest.
CLIENT_FP      Client-side fingerprints (JA4, JA4H). These describe the malware's
               own TLS/HTTP stack and survive the ablation.
BEHAVIOURAL    Packet sizes, timing, duration, byte ratios, beaconing regularity.
               The signal the programme claims to be using.
PROTOCOL       Coarse protocol/service mix.
META           Identifiers and labels. Never fed to a model.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable


class Group(str, Enum):
    DST_IDENTITY = "dst_identity"
    DST_PORT = "dst_port"
    CLIENT_FP = "client_fp"
    BEHAVIOURAL = "behavioural"
    PROTOCOL = "protocol"
    META = "meta"


class Kind(str, Enum):
    NUMERIC = "numeric"
    CATEGORICAL = "categorical"


@dataclass(frozen=True)
class Feature:
    name: str
    group: Group
    kind: Kind
    doc: str = ""


# --------------------------------------------------------------------------
# The schema. Adding a feature anywhere in the pipeline means adding it here;
# `validate_frame` enforces that, so an untagged column cannot silently reach a
# model and quietly survive the ablation.
# --------------------------------------------------------------------------

SCHEMA: tuple[Feature, ...] = (
    # -- meta ---------------------------------------------------------------
    Feature("uid", Group.META, Kind.CATEGORICAL, "Zeek connection uid"),
    Feature("ts", Group.META, Kind.NUMERIC, "Flow start, epoch seconds"),
    Feature("family", Group.META, Kind.CATEGORICAL, "Malware family, or 'benign'"),
    Feature("label", Group.META, Kind.NUMERIC, "1 malicious, 0 benign"),
    Feature("capture", Group.META, Kind.CATEGORICAL, "Source capture identifier"),
    Feature("src_ip", Group.META, Kind.CATEGORICAL, "Not modelled; kept for audit"),
    Feature("host_day", Group.META, Kind.CATEGORICAL,
            "src_ip|YYYY-MM-DD -- the unit the runbook requires results be "
            "reported at (SS5). Never modelled; used to aggregate scores."),

    # -- destination identity: everything the ablation strips ---------------
    Feature("dst_ip", Group.DST_IDENTITY, Kind.CATEGORICAL, "Destination address"),
    Feature("dst_ip_24", Group.DST_IDENTITY, Kind.CATEGORICAL, "Destination /24"),
    Feature("dst_ip_16", Group.DST_IDENTITY, Kind.CATEGORICAL, "Destination /16"),
    Feature("dst_asn", Group.DST_IDENTITY, Kind.CATEGORICAL, "Destination ASN"),
    Feature("dst_country", Group.DST_IDENTITY, Kind.CATEGORICAL, "Destination geo"),
    Feature("sni", Group.DST_IDENTITY, Kind.CATEGORICAL, "TLS server name"),
    Feature("http_host", Group.DST_IDENTITY, Kind.CATEGORICAL, "HTTP Host header"),
    Feature("dns_name", Group.DST_IDENTITY, Kind.CATEGORICAL, "Resolved name"),
    Feature("rdns", Group.DST_IDENTITY, Kind.CATEGORICAL, "Reverse DNS"),
    Feature("ja4s", Group.DST_IDENTITY, Kind.CATEGORICAL, "Server TLS fingerprint"),
    Feature("ja4ts", Group.DST_IDENTITY, Kind.CATEGORICAL, "Server TCP fingerprint"),
    Feature("ja4x", Group.DST_IDENTITY, Kind.CATEGORICAL, "X.509 cert fingerprint"),
    Feature("cert_subject", Group.DST_IDENTITY, Kind.CATEGORICAL, "Cert subject"),
    Feature("cert_issuer", Group.DST_IDENTITY, Kind.CATEGORICAL, "Cert issuer"),

    # -- the ambiguous one --------------------------------------------------
    Feature("dst_port", Group.DST_PORT, Kind.CATEGORICAL, "Destination port"),

    # -- client-side fingerprints: survive the ablation ---------------------
    Feature("ja4", Group.CLIENT_FP, Kind.CATEGORICAL, "Client TLS fingerprint"),
    Feature("ja4_a", Group.CLIENT_FP, Kind.CATEGORICAL, "JA4 part a (version/ALPN)"),
    Feature("ja4_b", Group.CLIENT_FP, Kind.CATEGORICAL, "JA4 part b (ciphers)"),
    Feature("ja4_c", Group.CLIENT_FP, Kind.CATEGORICAL, "JA4 part c (extensions)"),
    Feature("ja4h", Group.CLIENT_FP, Kind.CATEGORICAL, "Client HTTP fingerprint"),
    Feature("ja4t", Group.CLIENT_FP, Kind.CATEGORICAL, "Client TCP fingerprint"),

    # -- behavioural --------------------------------------------------------
    Feature("duration", Group.BEHAVIOURAL, Kind.NUMERIC, "Connection duration (s)"),
    Feature("orig_bytes", Group.BEHAVIOURAL, Kind.NUMERIC, "Bytes client to server"),
    Feature("resp_bytes", Group.BEHAVIOURAL, Kind.NUMERIC, "Bytes server to client"),
    Feature("orig_pkts", Group.BEHAVIOURAL, Kind.NUMERIC, "Packets client to server"),
    Feature("resp_pkts", Group.BEHAVIOURAL, Kind.NUMERIC, "Packets server to client"),
    Feature("byte_ratio", Group.BEHAVIOURAL, Kind.NUMERIC, "orig/(orig+resp) bytes"),
    Feature("pkt_ratio", Group.BEHAVIOURAL, Kind.NUMERIC, "orig/(orig+resp) packets"),
    Feature("mean_pkt_size_orig", Group.BEHAVIOURAL, Kind.NUMERIC, ""),
    Feature("mean_pkt_size_resp", Group.BEHAVIOURAL, Kind.NUMERIC, ""),
    Feature("bytes_per_sec", Group.BEHAVIOURAL, Kind.NUMERIC, "Throughput"),
    Feature("pkts_per_sec", Group.BEHAVIOURAL, Kind.NUMERIC, "Packet rate"),
    Feature("log_duration", Group.BEHAVIOURAL, Kind.NUMERIC, "log1p duration"),
    Feature("log_total_bytes", Group.BEHAVIOURAL, Kind.NUMERIC, "log1p total bytes"),
    # session-level, computed per (src_ip, dst_ip) group then joined back
    Feature("beacon_count", Group.BEHAVIOURAL, Kind.NUMERIC, "Connections in session"),
    Feature("beacon_interval_mean", Group.BEHAVIOURAL, Kind.NUMERIC, "Mean gap (s)"),
    Feature("beacon_interval_cv", Group.BEHAVIOURAL, Kind.NUMERIC,
            "Coefficient of variation of gaps; low CV means regular beaconing"),
    Feature("beacon_interval_mad", Group.BEHAVIOURAL, Kind.NUMERIC,
            "Median absolute deviation of gaps, normalised"),
    Feature("session_span", Group.BEHAVIOURAL, Kind.NUMERIC, "First to last, seconds"),
    Feature("session_fanout", Group.BEHAVIOURAL, Kind.NUMERIC,
            "Distinct destinations contacted by this source"),
    Feature("hour_of_day", Group.BEHAVIOURAL, Kind.NUMERIC, "Local hour, cyclic-encoded"),
    Feature("hour_sin", Group.BEHAVIOURAL, Kind.NUMERIC, ""),
    Feature("hour_cos", Group.BEHAVIOURAL, Kind.NUMERIC, ""),

    # -- protocol -----------------------------------------------------------
    Feature("proto", Group.PROTOCOL, Kind.CATEGORICAL, "tcp/udp/icmp"),
    Feature("service", Group.PROTOCOL, Kind.CATEGORICAL, "Zeek service guess"),
    Feature("conn_state", Group.PROTOCOL, Kind.CATEGORICAL, "Zeek conn_state"),
)

BY_NAME: dict[str, Feature] = {f.name: f for f in SCHEMA}

META_COLUMNS: tuple[str, ...] = tuple(f.name for f in SCHEMA if f.group is Group.META)

#: Groups stripped by the destination-IP ablation. DST_PORT is added
#: conditionally -- see `modelling_columns`.
ABLATED_GROUPS: frozenset[Group] = frozenset({Group.DST_IDENTITY})


@dataclass(frozen=True)
class FeatureSet:
    """A named, resolved set of modelling columns.

    Two of these -- 'full' and 'ablated' -- are what the ablation runner compares.
    """

    name: str
    columns: tuple[str, ...]
    groups: tuple[Group, ...]
    drop_port: bool = False
    numeric: tuple[str, ...] = field(default_factory=tuple)
    categorical: tuple[str, ...] = field(default_factory=tuple)

    def describe(self) -> str:
        return (
            f"{self.name}: {len(self.columns)} columns "
            f"({len(self.numeric)} numeric, {len(self.categorical)} categorical) "
            f"from groups {[g.value for g in self.groups]}"
            + (" [dst_port dropped]" if self.drop_port else "")
        )


def modelling_columns(
    available: Iterable[str],
    *,
    ablate_destination: bool,
    drop_port: bool = False,
    name: str | None = None,
) -> FeatureSet:
    """Resolve the columns a model may see.

    Parameters
    ----------
    available
        Columns actually present in the frame. Intersecting against this keeps
        the schema aspirational -- a capture missing HTTP still works.
    ablate_destination
        True for the ablated arm: drops every DST_IDENTITY feature.
    drop_port
        Whether to also drop dst_port. Defaults to True at the call sites: a C2
        endpoint is an ip:port pair, and the feeds this project benchmarks
        against (Feodo, ThreatFox) publish indicators in exactly that form, so
        keeping the port would leave half the endpoint inside the
        "behaviour only" arm. The protocol-choice signal survives via `service`.
        Run `tiresias.cli port-audit` to check that reasoning against your own
        corpus, and record the outcome in DECISIONS.md.
    """
    available = set(available)
    allowed = {Group.CLIENT_FP, Group.BEHAVIOURAL, Group.PROTOCOL}
    if not ablate_destination:
        allowed.add(Group.DST_IDENTITY)
    if not drop_port:
        allowed.add(Group.DST_PORT)

    cols = tuple(
        f.name for f in SCHEMA if f.group in allowed and f.name in available
    )
    numeric = tuple(c for c in cols if BY_NAME[c].kind is Kind.NUMERIC)
    categorical = tuple(c for c in cols if BY_NAME[c].kind is Kind.CATEGORICAL)
    return FeatureSet(
        name=name or ("ablated" if ablate_destination else "full"),
        columns=cols,
        groups=tuple(sorted(allowed, key=lambda g: g.value)),
        drop_port=drop_port,
        numeric=numeric,
        categorical=categorical,
    )


def validate_frame(columns: Iterable[str], *, strict: bool = True) -> list[str]:
    """Return columns not present in the schema.

    Called before every model fit. An untagged column is a potential silent
    ablation leak, so by default this raises rather than warns.
    """
    unknown = sorted(set(columns) - set(BY_NAME))
    if unknown and strict:
        raise ValueError(
            "Untagged columns reached the model: "
            + ", ".join(unknown)
            + ". Add them to features.SCHEMA with an explicit group. An untagged "
              "column may be destination-identifying, which would invalidate the "
              "ablation."
        )
    return unknown


def assert_ablation_is_clean(feature_set: FeatureSet) -> None:
    """Belt-and-braces check that the ablated arm contains no identity features.

    Cheap, and guards the one result that must not be wrong.
    """
    leaked = [c for c in feature_set.columns
              if BY_NAME[c].group is Group.DST_IDENTITY]
    if leaked:
        raise AssertionError(
            f"Ablated feature set '{feature_set.name}' still contains "
            f"destination-identity columns: {leaked}"
        )
