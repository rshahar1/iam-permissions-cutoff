"""Effective Grants: which actions a principal's own identity policies grant.

The one place that walks a principal's managed, inline and group policies and decides whether an action is granted.
Glossary: ``GLOSSARY.md`` (Grant, Effective Grants, Unconditional Deny, Resource Scope). Deny rule: ADR-0001, only a
Deny with no Condition whose Resource includes ``"*"`` removes a Grant. Conditions on Allow statements, permission
boundaries, SCPs and session policies are not evaluated.
"""

from __future__ import annotations

from enum import Enum
from fnmatch import fnmatchcase
from typing import TYPE_CHECKING, NamedTuple

from iam_audit.models import IAMUser

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping, Sequence

    from iam_audit.models import PolicyStatement, Principal

_FULL_WILDCARDS = frozenset({"*", "*:*"})


class ResourceScope(Enum):
    """How widely an Allow must apply for a question to count it as a Grant."""

    ALL_RESOURCES = "all_resources"
    """``"*"`` in Resource, or any NotResource."""
    ANY_RESOURCE = "any_resource"
    """Any Allow, including one limited to specific resources."""


class SourcedStatement(NamedTuple):
    """A statement of an identity policy, with the policy it came from."""

    policy_name: str
    policy_type: str
    """``"managed"``, ``"inline"`` or ``"group"``."""
    is_aws_managed: bool
    statement: PolicyStatement


def action_matches(patterns: Iterable[str], action: str) -> bool:
    """True if any IAM action glob in ``patterns`` matches ``action`` (case-insensitive).

    IAM wildcards are only ``*`` and ``?``, so ``[`` is escaped for fnmatch.
    """
    name = action.lower()
    return any(fnmatchcase(name, pattern.lower().replace("[", "[[]")) for pattern in patterns)


def statement_matches_action(statement: PolicyStatement, action: str) -> bool:
    """True if the Action or NotAction element of ``statement`` matches ``action``, whatever its Effect."""
    if statement.actions and action_matches(statement.actions, action):
        return True
    return bool(statement.not_actions) and not action_matches(statement.not_actions, action)


def grants_all_actions(statement: PolicyStatement) -> bool:
    """True when an Action element is a full wildcard (``"*"`` or ``"*:*"``)."""
    return any(action in _FULL_WILDCARDS for action in statement.actions)


def applies_to_all_resources(statement: PolicyStatement) -> bool:
    """True when Resource contains ``"*"`` or the statement uses NotResource (all except some)."""
    return "*" in statement.resources or bool(statement.not_resources)


def is_unconditional_deny(statement: PolicyStatement) -> bool:
    """True for a Deny with no Condition whose Resource includes ``"*"``: the only Deny that removes a Grant."""
    return statement.effect == "Deny" and "*" in statement.resources and not statement.conditions


def identity_statements(principal: Principal) -> Iterator[SourcedStatement]:
    """Yield every statement of the principal's managed, inline and (for users) group policies."""
    for attached in principal.attached_policies:
        for statement in attached.document.statements:
            yield SourcedStatement(attached.name, "managed", attached.is_aws_managed, statement)
    for inline in principal.inline_policies:
        for statement in inline.document.statements:
            yield SourcedStatement(inline.name, "inline", False, statement)
    if isinstance(principal, IAMUser):
        for group in principal.group_policies:
            for statement in group.document.statements:
                yield SourcedStatement(group.name, "group", group.is_aws_managed, statement)


def _in_scope(statement: PolicyStatement, scope: ResourceScope) -> bool:
    return scope is ResourceScope.ANY_RESOURCE or applies_to_all_resources(statement)


def _service_of(pattern: str) -> str | None:
    """The lower-cased service of a ``service:action`` pattern, or None if absent or wildcarded."""
    service, separator, _ = pattern.partition(":")
    if not separator or "*" in service or "?" in service:
        return None
    return service.lower()


class EffectiveGrants:
    """The Grants of one principal that remain after Unconditional Denies are applied.

    Build with :meth:`of`. Answers are cached, so ask freely.
    """

    def __init__(
        self,
        allows: list[SourcedStatement],
        denies: list[PolicyStatement],
        catalog: Mapping[str, Sequence[str]],
    ) -> None:
        """Use :meth:`of` instead."""
        self._allows = allows
        self._denies = denies
        self._catalog = catalog
        self._cache: dict[tuple[str, ResourceScope], frozenset[str]] = {}

    @classmethod
    def of(cls, principal: Principal, catalog: Mapping[str, Sequence[str]] | None = None) -> EffectiveGrants:
        """Collect the Grants of ``principal``.

        ``catalog`` maps each service namespace to its known action names (the bundled Action Catalog). It is
        needed only by :meth:`granted_services`, to expand ``*`` and NotAction Grants into the services they reach.
        """
        statements = list(identity_statements(principal))
        allows = [source for source in statements if source.statement.effect == "Allow"]
        denies = [source.statement for source in statements if is_unconditional_deny(source.statement)]
        return cls(allows, denies, catalog or {})

    def granting_policies(self, action: str, scope: ResourceScope) -> frozenset[str]:
        """Names of the policies granting ``action`` within ``scope``; empty if not granted or denied."""
        key = (action.lower(), scope)
        if key not in self._cache:
            self._cache[key] = self._evaluate(action, scope)
        return self._cache[key]

    def granted_services(self, scope: ResourceScope) -> frozenset[str]:
        """Lower-cased service namespaces in which at least one action is granted within ``scope``.

        Probes every Action Catalog action, plus each ``service:action`` pattern written in an Allow statement as
        itself, so ``s3:Get*`` counts for ``s3`` even when the catalog lists no matching action, while a Deny on
        ``s3:*`` still removes it.
        """
        probes = [f"{service}:{action}" for service, actions in self._catalog.items() for action in actions]
        probes += [pattern for source in self._allows for pattern in source.statement.actions if _service_of(pattern)]
        return frozenset(
            service
            for probe in probes
            if (service := _service_of(probe)) is not None and self.granting_policies(probe, scope)
        )

    def is_full_admin(self) -> bool:
        """True if an Allow grants ``*`` on all resources and no Unconditional Deny narrows it."""
        has_admin_allow = any(
            grants_all_actions(source.statement) and applies_to_all_resources(source.statement)
            for source in self._allows
        )
        return has_admin_allow and not self._denies

    def _evaluate(self, action: str, scope: ResourceScope) -> frozenset[str]:
        if any(statement_matches_action(deny, action) for deny in self._denies):
            return frozenset()
        return frozenset(
            source.policy_name
            for source in self._allows
            if _in_scope(source.statement, scope) and statement_matches_action(source.statement, action)
        )
