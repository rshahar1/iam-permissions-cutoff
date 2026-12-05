from __future__ import annotations

import importlib.resources
import json
import logging
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, NamedTuple

from iam_audit.analyzers.grants import EffectiveGrants, ResourceScope
from iam_audit.models import Finding, FindingCategory, Severity

if TYPE_CHECKING:
    from iam_audit.models import Principal, ServiceLastAccessedRecord

SENSITIVE_SERVICES: frozenset[str] = frozenset(
    {"iam", "kms", "sts", "organizations", "secretsmanager"}
)

TRACKED_ONLY_NOTE = "Only actions tracked by AWS Access Advisor are assessed."

logger = logging.getLogger(__name__)


class _UsageResult(NamedTuple):
    unused: list[str]
    keep: list[str]
    last_accessed: str | None
    granularity: str


def load_actions_map() -> dict[str, list[str]]:
    """Load the bundled service → known-actions catalog."""
    data = (
        importlib.resources.files("iam_audit") / "data" / "iam_actions.json"
    ).read_text()
    result: dict[str, list[str]] = json.loads(data)
    return result


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


def _compare_tracked_actions(
    grants: EffectiveGrants, service: str, access_record: ServiceLastAccessedRecord, cutoff: datetime
) -> _UsageResult | None:
    """Compare granted actions with Access Advisor's tracked actions (untracked ones are skipped)."""
    used: set[str] = set()
    unused: set[str] = set()
    last_accessed: datetime | None = None
    for tracked in access_record.tracked_actions or []:
        if not grants.granting_policies(f"{service}:{tracked.action_name}", ResourceScope.ANY_RESOURCE):
            continue
        accessed_at = _ensure_utc(tracked.last_accessed_time)
        if accessed_at and accessed_at >= cutoff:
            used.add(tracked.action_name)
            if last_accessed is None or accessed_at > last_accessed:
                last_accessed = accessed_at
        else:
            unused.add(tracked.action_name)
    if not unused:
        return None
    last_str = last_accessed.isoformat() if last_accessed else None
    return _UsageResult(sorted(unused), sorted(used), last_str, "ACTION_LEVEL")


def _compare_service_usage(
    grants: EffectiveGrants,
    service: str,
    access_record: ServiceLastAccessedRecord,
    threshold_days: int,
) -> _UsageResult | None:
    cutoff = datetime.now(UTC) - timedelta(days=threshold_days)
    if access_record.tracked_actions:
        return _compare_tracked_actions(grants, service, access_record, cutoff)

    last_auth = _ensure_utc(access_record.last_authenticated)
    if last_auth and last_auth >= cutoff:
        return None
    return _UsageResult([], [], last_auth.isoformat() if last_auth else None, "SERVICE_LEVEL")


def _severity_for_unused(
    service: str, unused_actions: list[str], granularity: str
) -> Severity:
    if service in SENSITIVE_SERVICES:
        return Severity.HIGH
    if granularity == "SERVICE_LEVEL":
        return Severity.MEDIUM
    if len(unused_actions) <= 2:
        return Severity.LOW
    return Severity.MEDIUM


def _never_accessed_finding(principal: Principal, service: str) -> Finding:
    return Finding(
        principal_arn=principal.arn,
        principal_name=principal.name,
        principal_type=principal.principal_type,
        category=FindingCategory.UNUSED_PERMISSION,
        severity=_severity_for_unused(service, [], "SERVICE_LEVEL"),
        title=f"Unused service access: {service}",
        description=f"Principal has permissions for {service} but has never accessed it.",
        recommendation=f"Remove unused {service} permissions from policies.",
        metadata={
            "service_namespace": service,
            "unused_actions": None,
            "keep_actions": None,
            "last_accessed": None,
            "granularity": "SERVICE_LEVEL",
        },
    )


def _usage_finding(principal: Principal, service: str, usage: _UsageResult) -> Finding:
    action_level = usage.granularity == "ACTION_LEVEL"
    unused = usage.unused
    title_suffix = f": {', '.join(unused[:5])}{'...' if len(unused) > 5 else ''}" if unused else ""
    description = f"Principal has {len(unused) if unused else 'service'} unused permission(s) for {service}."
    if action_level:
        description += f" {TRACKED_ONLY_NOTE}"
    return Finding(
        principal_arn=principal.arn,
        principal_name=principal.name,
        principal_type=principal.principal_type,
        category=FindingCategory.UNUSED_PERMISSION,
        severity=_severity_for_unused(service, unused, usage.granularity),
        title=f"Unused {service} permissions{title_suffix}",
        description=description,
        recommendation=f"Remove unused {service} permissions from policies.",
        metadata={
            "service_namespace": service,
            "granularity": usage.granularity,
            "last_accessed": usage.last_accessed,
            "unused_actions": unused if action_level else None,
            "keep_actions": usage.keep if action_level else None,
        },
    )


def analyze_unused_permissions(
    principals: list[Principal],
    access_data: dict[str, list[ServiceLastAccessedRecord]],
    threshold_days: int,
    data_gap_arns: set[str] | None = None,
) -> list[Finding]:
    """Report granted permissions not used within ``threshold_days`` per Access Advisor."""
    data_gap_arns = data_gap_arns or set()
    actions_map = load_actions_map()
    findings: list[Finding] = []

    for principal in principals:
        if principal.arn in data_gap_arns:
            continue
        records = access_data.get(principal.arn, [])
        access_by_service = {r.service_namespace.lower(): r for r in records}

        grants = EffectiveGrants.of(principal, actions_map)
        for service in sorted(grants.granted_services(ResourceScope.ANY_RESOURCE)):
            access_record = access_by_service.get(service)
            if access_record is None:
                findings.append(_never_accessed_finding(principal, service))
                continue
            usage = _compare_service_usage(grants, service, access_record, threshold_days)
            if usage is not None:
                findings.append(_usage_finding(principal, service, usage))

    return findings
