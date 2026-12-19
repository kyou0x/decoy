# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Telemetry detectors over per-host windows (only when ClickHouse is configured).

Every closed window of `DECOY__DETECTOR_WINDOW_SECONDS`, per workspace:

1. ClickHouse aggregates DNS, flow and IDS telemetry per internal host (`HostWindow`).
2. Window rules (`decoy.analytics.window_rules`) evaluate the host metrics.
3. Per-host baselines: z-score of the window against the host's own previous windows.
4. Isolation Forest (fixed seed) fit on the hosts' previous and current windows scores the
   current ones.
5. An optional supervised model (`decoy-detect train`) scores the host metrics.

Each finding becomes an `analytics_findings` row and an alert with source `analytics`,
deduplicated per (detector key, host, window). Detectors only add alerts: they never
change, suppress or downgrade decoy alerts. Everything is deterministic for the same
telemetry.
"""

import math
import statistics
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import cache
from pathlib import Path
from typing import Any

from loguru import logger
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import config
from decoy.analytics import queries
from decoy.analytics.baseline import deviation, history_with_gaps
from decoy.analytics.clickhouse import TelemetryClient, tenants
from decoy.analytics.dns_features import ratio, subdomain_features
from decoy.analytics.hunts import Network, in_networks, is_ip, networks
from decoy.analytics.iforest import IsolationForest
from decoy.analytics.metrics import BASELINE_METRICS, FOREST_FEATURES, METRICS
from decoy.analytics.supervised import LogisticModel, load_model
from decoy.analytics.types import ExplanationItem, FindingExplanation, HostWindow
from decoy.analytics.window_rules import WindowRule, active_rules, context, explain, match
from decoy.db.enums import AlertSource, AlertStatus, DetectorKind, Severity
from decoy.db.models import Alert, AnalyticsFinding, Workspace, new_uuid7
from decoy.engine.pipeline import publish_alerts

FOREST_SEED = 0
FOREST_TREES = 100
FOREST_SAMPLE = 256
FOREST_MIN_TRAINING = 64
"""Host windows of history needed before the forest scores anything."""
FOREST_MAX_TRAINING = 20_000
MAX_FINDINGS_PER_WINDOW = 200
"""Per workspace and window; the strongest are kept (a broken sensor must not page 10k times)."""


@dataclass(frozen=True, slots=True)
class Finding:
    detector: DetectorKind
    key: str
    title: str
    host_ip: str
    hostname: str
    severity: Severity
    score: float
    explanation: FindingExplanation
    techniques: tuple[str, ...] = ()


@dataclass(slots=True)
class HostHistory:
    """Per-metric `{bucket epoch: value}` of a host's previous windows."""

    series: dict[str, dict[int, float]] = field(default_factory=dict)


def _label(w: HostWindow) -> str:
    return f"{w.host_ip} ({w.hostname})" if w.hostname else w.host_ip


def _f(row: dict[str, Any], key: str) -> float:
    v = row.get(key)
    return float(v) if isinstance(v, int | float) else 0.0


# --- Windows -------------------------------------------------------------------------


def build_windows(
    dns_rows: Sequence[dict[str, Any]],
    flow_rows: Sequence[dict[str, Any]],
    ids_rows: Sequence[dict[str, Any]],
    *,
    internal: Sequence[Network],
    exclude: Sequence[Network],
) -> list[HostWindow]:
    """Merge the per-host aggregates into windows of internal, non-excluded hosts with
    every metric of `METRICS` set (0 when the host has no telemetry of that kind)."""
    hosts: dict[str, HostWindow] = {}

    def host(ip: str) -> HostWindow | None:
        """Addresses must be internal and not excluded; a hostname key (Sysmon DNS rows
        without an address) is an internal endpoint."""
        if not ip or (is_ip(ip) and (not in_networks(ip, internal) or in_networks(ip, exclude))):
            return None
        if ip not in hosts:
            hosts[ip] = HostWindow(host_ip=ip, metrics=dict.fromkeys(METRICS, 0.0))
        return hosts[ip]

    for r in dns_rows:
        w = host(str(r.get("host_ip") or ""))
        if w is None:
            continue
        w.hostname = str(r.get("hostname") or "")[:255]
        w.top_apex = str(r.get("top_apex") or "")
        sample = r.get("apex_sample") or []
        w.apex_sample = sorted(str(q) for q in sample)
        n = _f(r, "dns_query_count")
        m = w.metrics
        m["dns_query_count"] = n
        m["dns_unique_qnames"] = _f(r, "dns_unique_qnames")
        m["dns_unique_subdomains"] = _f(r, "dns_unique_subdomains")
        m["dns_nxdomain_count"] = _f(r, "dns_nxdomain_count")
        m["dns_nxdomain_ratio"] = ratio(_f(r, "dns_nxdomain_count"), n)
        m["dns_txt_null_ratio"] = ratio(_f(r, "dns_txt_null_count"), n)
        m.update(subdomain_features(w.apex_sample, w.top_apex))
    for r in flow_rows:
        w = host(str(r.get("host_ip") or ""))
        if w is None:
            continue
        m = w.metrics
        for k in ("conn_count", "unique_dst_ips", "unique_dst_ports", "bytes_out", "bytes_in"):
            m[k] = _f(r, k)
        m["failed_conn_ratio"] = ratio(_f(r, "failed_conns"), _f(r, "conn_count"))
    for r in ids_rows:
        w = host(str(r.get("host_ip") or ""))
        if w is not None:
            w.metrics["ids_alert_count"] = _f(r, "ids_alert_count")
    return [hosts[k] for k in sorted(hosts)]


def build_history(rows: Sequence[dict[str, Any]], metrics: Sequence[str]) -> dict[str, HostHistory]:
    """`{host: HostHistory}` from the `*_HISTORY` rows (parallel arrays per host)."""
    out: dict[str, HostHistory] = {}
    for r in rows:
        ip = str(r.get("host_ip") or "")
        buckets = [int(b) for b in r.get("buckets") or []]
        h = out.setdefault(ip, HostHistory())
        for m in metrics:
            values = r.get(m) or []
            h.series.setdefault(m, {}).update(
                {b: float(v) for b, v in zip(buckets, values, strict=False)}
            )
    return out


def merge_history(*parts: dict[str, HostHistory]) -> dict[str, HostHistory]:
    out: dict[str, HostHistory] = {}
    for part in parts:
        for ip, h in part.items():
            out.setdefault(ip, HostHistory()).series.update(h.series)
    return out


# --- Detectors (pure) ----------------------------------------------------------------


def rule_findings(windows: Sequence[HostWindow], rules: Sequence[WindowRule]) -> list[Finding]:
    out = []
    for w in windows:
        for rule in match(list(rules), w):
            items = explain(rule, context(w))
            out.append(
                Finding(
                    detector=DetectorKind.WINDOW_RULE,
                    key=rule.key,
                    title=f"{rule.name} on {_label(w)}",
                    host_ip=w.host_ip,
                    hostname=w.hostname,
                    severity=rule.severity,
                    score=1.0,
                    explanation=FindingExplanation(
                        detector=DetectorKind.WINDOW_RULE,
                        summary=rule.description or rule.name,
                        items=items,
                        metrics=w.metrics,
                    ),
                    techniques=tuple(rule.techniques),
                )
            )
    return out


def baseline_findings(
    windows: Sequence[HostWindow],
    history: dict[str, HostHistory],
    *,
    start: int,
    end: int,
    step: int,
    threshold: float,
) -> list[Finding]:
    """`start`/`end`: epoch bounds of the history (end = this window's start)."""
    out = []
    for w in windows:
        h = history.get(w.host_ip)
        if h is None:
            continue
        for metric in BASELINE_METRICS:
            series = h.series.get(metric.name, {})
            past = history_with_gaps(list(series), list(series.values()), start, end, step)
            d = deviation(metric, w.metrics.get(metric.name, 0.0), past, threshold=threshold)
            if d is None:
                continue
            desc = METRICS[metric.name]
            out.append(
                Finding(
                    detector=DetectorKind.BASELINE,
                    key=f"baseline-{metric.name}".replace("_", "-"),
                    title=f"{desc} far above baseline on {_label(w)}",
                    host_ip=w.host_ip,
                    hostname=w.hostname,
                    severity=Severity.HIGH if d.z >= 2 * threshold else Severity.MEDIUM,
                    score=d.z,
                    explanation=FindingExplanation(
                        detector=DetectorKind.BASELINE,
                        summary=(
                            f"{desc}: {d.value:g} in this window, {d.z:g} standard deviations "
                            f"above the host's mean of {d.mean:.1f} over {d.samples} windows."
                        ),
                        items=[
                            ExplanationItem(
                                feature=metric.name,
                                value=d.value,
                                expected=round(d.mean, 3),
                                detail=f"mean {d.mean:.1f}, std {d.std:.1f}, z {d.z:g}",
                                weight=d.z,
                            )
                        ],
                        metrics=w.metrics,
                    ),
                )
            )
    return out


def _forest_vector(values: dict[str, float]) -> list[float]:
    return [math.log1p(max(values.get(f, 0.0), 0.0)) for f in FOREST_FEATURES]


def training_vectors(history: dict[str, HostHistory]) -> list[list[float]]:
    """One vector per (host, past window) with any telemetry, in a deterministic order,
    evenly thinned to `FOREST_MAX_TRAINING`."""
    vectors: list[list[float]] = []
    for ip in sorted(history):
        h = history[ip]
        buckets = sorted({b for s in h.series.values() for b in s})
        for b in buckets:
            vectors.append(
                _forest_vector({f: h.series.get(f, {}).get(b, 0.0) for f in FOREST_FEATURES})
            )
    if len(vectors) > FOREST_MAX_TRAINING:
        stride = len(vectors) / FOREST_MAX_TRAINING
        vectors = [vectors[int(i * stride)] for i in range(FOREST_MAX_TRAINING)]
    return vectors


def forest_findings(
    windows: Sequence[HostWindow],
    training: list[list[float]],
    *,
    threshold: float,
    seed: int = FOREST_SEED,
) -> list[Finding]:
    """Fit on the past host windows plus the current ones (a point inside the data is
    isolated in a few splits when it is anomalous; a point the forest never saw only ever
    follows the extreme branch), then score the current windows."""
    if len(training) < FOREST_MIN_TRAINING or not windows:
        return []
    current = [_forest_vector(w.metrics) for w in windows]
    forest = IsolationForest(FOREST_TREES, FOREST_SAMPLE, seed).fit(training + current)
    columns = list(zip(*training, strict=True))
    medians = [statistics.median(col) for col in columns]
    # Robust spread (MAD scaled to a standard deviation) of each log feature.
    spreads = [
        max(1.4826 * statistics.median(abs(v - m) for v in col), 0.05)
        for col, m in zip(columns, medians, strict=True)
    ]
    out = []
    for w, x in zip(windows, current, strict=True):
        score = round(forest.score(x), 4)
        if score < threshold:
            continue
        dev = [(x[i] - medians[i]) / spreads[i] for i in range(len(x))]
        top = sorted(range(len(dev)), key=lambda i: (-abs(dev[i]), i))[:3]
        items = [
            ExplanationItem(
                feature=FOREST_FEATURES[i],
                value=w.metrics.get(FOREST_FEATURES[i], 0.0),
                expected=round(math.expm1(medians[i]), 3),
                detail=f"{METRICS[FOREST_FEATURES[i]]}: {w.metrics.get(FOREST_FEATURES[i], 0.0):g} "
                f"(typical {math.expm1(medians[i]):.1f})",
                weight=round(dev[i], 2),
            )
            for i in top
            if abs(dev[i]) >= 1
        ]
        out.append(
            Finding(
                detector=DetectorKind.ISOLATION_FOREST,
                key="isolation-forest",
                title=f"Anomalous host activity on {_label(w)}",
                host_ip=w.host_ip,
                hostname=w.hostname,
                severity=Severity.MEDIUM if score >= 0.8 else Severity.LOW,
                score=score,
                explanation=FindingExplanation(
                    detector=DetectorKind.ISOLATION_FOREST,
                    summary=(
                        f"Isolation Forest score {score:g} (threshold {threshold:g}) against "
                        f"{len(training)} past host windows. Furthest from typical (robust "
                        "deviations on a log scale):"
                    ),
                    items=items,
                    metrics=w.metrics,
                    model_version=f"seed={seed},trees={FOREST_TREES},sample={FOREST_SAMPLE}",
                ),
            )
        )
    return out


def model_findings(windows: Sequence[HostWindow], model: LogisticModel) -> list[Finding]:
    out = []
    for w in windows:
        x = model.vector(w.metrics)
        if x is None:
            continue
        p = round(model.probability(x), 4)
        if p < model.threshold:
            continue
        contrib = model.contributions(x)
        top = sorted(range(len(contrib)), key=lambda i: (-contrib[i], i))[:5]
        out.append(
            Finding(
                detector=DetectorKind.SUPERVISED,
                key=model.model_id,
                title=f"Model {model.model_id} flags {_label(w)}",
                host_ip=w.host_ip,
                hostname=w.hostname,
                severity=Severity.HIGH if p >= 0.9 else Severity.MEDIUM,
                score=p,
                explanation=FindingExplanation(
                    detector=DetectorKind.SUPERVISED,
                    summary=(
                        f"Probability {p:g} (threshold {model.threshold:g}) from a logistic "
                        f"model trained on {model.dataset or 'a labeled dataset'}."
                    ),
                    items=[
                        ExplanationItem(
                            feature=model.features[i],
                            value=x[i],
                            expected=round(model.means[i], 3),
                            detail=f"contribution {contrib[i]:+.3f}",
                            weight=round(contrib[i], 4),
                        )
                        for i in top
                    ],
                    metrics=w.metrics,
                    model_version=model.model_id,
                ),
            )
        )
    return out


@cache
def _load_model_cached(path: str) -> LogisticModel | None:
    try:
        model = load_model(path)
    except (OSError, ValueError) as exc:
        logger.error("supervised detector disabled: cannot load {}: {}", path, exc)
        return None
    if model.subject != "host_window":
        logger.error("supervised detector disabled: {} is a {} model", path, model.subject)
        return None
    missing = [f for f in model.features if f not in METRICS]
    if missing:
        logger.error("supervised detector disabled: unknown features {}", missing)
        return None
    return model


def configured_model() -> LogisticModel | None:
    path = config.DECOY__DETECTOR_MODEL_PATH
    return _load_model_cached(str(Path(path))) if path else None


def cap(findings: list[Finding]) -> list[Finding]:
    order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}
    ranked = sorted(findings, key=lambda f: (order[f.severity], -f.score, f.host_ip, f.key))
    return ranked[:MAX_FINDINGS_PER_WINDOW]


# --- Telemetry and persistence ---------------------------------------------------------


async def collect(
    client: TelemetryClient,
    workspace_id: uuid.UUID,
    start: datetime,
    end: datetime,
    *,
    internal: Sequence[Network],
    exclude: Sequence[Network],
    max_rows: int,
) -> tuple[list[HostWindow], dict[str, HostHistory]]:
    scope: dict[str, Any] = {"tenants": tenants(workspace_id), "limit": max_rows}
    win = {**scope, "start": start, "end": end}
    dns = await client.query(queries.DNS_WINDOW, win, max_rows=max_rows)
    flows = await client.query(queries.FLOW_WINDOW, win, max_rows=max_rows)
    ids = await client.query(queries.IDS_WINDOW, win, max_rows=max_rows)
    windows = build_windows(dns, flows, ids, internal=internal, exclude=exclude)
    if not windows:
        return [], {}
    hosts = [w.host_ip for w in windows]
    past = {
        **scope,
        "start": start - timedelta(days=config.DECOY__DETECTOR_BASELINE_DAYS),
        "end": start,
        "step": int((end - start).total_seconds()),
        "hosts": hosts,
    }
    dns_h = await client.query(queries.DNS_HISTORY, past, max_rows=max_rows)
    flow_h = await client.query(queries.FLOW_HISTORY, past, max_rows=max_rows)
    history = merge_history(
        build_history(dns_h, ["dns_query_count", "dns_unique_qnames", "dns_nxdomain_count"]),
        build_history(flow_h, ["conn_count", "unique_dst_ips", "unique_dst_ports", "bytes_out"]),
    )
    return windows, history


def detect(
    windows: Sequence[HostWindow],
    history: dict[str, HostHistory],
    *,
    start: datetime,
    end: datetime,
    rules: Sequence[WindowRule],
    model: LogisticModel | None,
    zscore: float,
    forest_threshold: float,
) -> list[Finding]:
    step = int((end - start).total_seconds())
    hist_start = int((start - timedelta(days=config.DECOY__DETECTOR_BASELINE_DAYS)).timestamp())
    findings = rule_findings(windows, rules)
    findings += baseline_findings(
        windows, history, start=hist_start, end=int(start.timestamp()), step=step, threshold=zscore
    )
    findings += forest_findings(windows, training_vectors(history), threshold=forest_threshold)
    if model is not None:
        findings += model_findings(windows, model)
    return cap(findings)


def _summary(f: Finding) -> str:
    lines = [f.explanation.summary]
    lines += [f"- {i.detail}" for i in f.explanation.items if i.detail]
    return "\n".join(lines)


async def store_findings(
    db: AsyncSession,
    workspace_id: uuid.UUID,
    findings: Sequence[Finding],
    *,
    start: datetime,
    end: datetime,
) -> list[uuid.UUID]:
    """Insert new findings and their alerts; returns the new alert ids (caller commits)."""
    new_alerts: list[uuid.UUID] = []
    for f in findings:
        dedup = f"analytics:{f.key}:{f.host_ip}:{start.isoformat()}"[:255]
        alert_id = (
            await db.execute(
                insert(Alert)
                .values(
                    id=new_uuid7(),
                    workspace_id=workspace_id,
                    rule_key=f"analytics:{f.key}"[:128],
                    source=AlertSource.ANALYTICS,
                    dedup_key=dedup,
                    title=f.title[:512],
                    severity=f.severity,
                    status=AlertStatus.OPEN,
                    summary=_summary(f),
                    techniques=[t[:32] for t in f.techniques],
                )
                .on_conflict_do_nothing(constraint="uq_alerts_workspace_dedup")
                .returning(Alert.id)
            )
        ).scalar_one_or_none()
        if alert_id is None:
            continue
        new_alerts.append(alert_id)
        await db.execute(
            insert(AnalyticsFinding)
            .values(
                id=new_uuid7(),
                workspace_id=workspace_id,
                alert_id=alert_id,
                detector=f.detector,
                key=f.key[:128],
                dedup_key=dedup,
                host=f.host_ip,
                hostname=f.hostname,
                window_start=start,
                window_end=end,
                severity=f.severity,
                score=f.score,
                explanation=f.explanation.model_dump(mode="json"),
            )
            .on_conflict_do_nothing(constraint="uq_analytics_findings_dedup")
        )
    return new_alerts


@dataclass(slots=True)
class DetectorState:
    """Last window analyzed per workspace by this worker process."""

    done: dict[uuid.UUID, datetime] = field(default_factory=dict)


def last_closed_window(now: datetime, step_s: int) -> tuple[datetime, datetime]:
    epoch = int(now.timestamp())
    end = epoch - epoch % step_s
    return datetime.fromtimestamp(end - step_s, UTC), datetime.fromtimestamp(end, UTC)


async def run_detectors(
    db: AsyncSession,
    client: TelemetryClient,
    state: DetectorState,
    redis: Redis | None = None,
    now: datetime | None = None,
) -> int:
    """Analyze the last closed window of every workspace not analyzed yet; returns new
    alerts. Alerts go to the `decoy:alerts` stream like engine alerts."""
    start, end = last_closed_window(now or datetime.now(UTC), config.DECOY__DETECTOR_WINDOW_SECONDS)
    internal = networks(config.DECOY__ANALYTICS_INTERNAL_CIDRS)
    exclude = networks(config.DECOY__ANALYTICS_EXCLUDE_CIDRS)
    rules = active_rules()
    model = configured_model()
    total = 0
    for ws_id in (await db.execute(select(Workspace.id).order_by(Workspace.id))).scalars():
        if state.done.get(ws_id) == start:
            continue
        windows, history = await collect(
            client, ws_id, start, end, internal=internal, exclude=exclude,
            max_rows=config.DECOY__CLICKHOUSE_MAX_ROWS,
        )  # fmt: skip
        findings = detect(
            windows, history, start=start, end=end, rules=rules, model=model,
            zscore=config.DECOY__DETECTOR_ZSCORE,
            forest_threshold=config.DECOY__DETECTOR_FOREST_THRESHOLD,
        )  # fmt: skip
        alert_ids = await store_findings(db, ws_id, findings, start=start, end=end)
        await db.commit()
        state.done[ws_id] = start
        if alert_ids and redis is not None:
            await publish_alerts(redis, ws_id, alert_ids)
        total += len(alert_ids)
    return total
