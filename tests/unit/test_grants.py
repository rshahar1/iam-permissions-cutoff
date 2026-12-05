"""Effective Grants: what a principal's identity policies grant, through the module's public interface only."""

from __future__ import annotations

import pytest

from iam_audit.analyzers.grants import EffectiveGrants, ResourceScope, statement_matches_action
from iam_audit.models import InlinePolicy, PolicyDocument, PolicyStatement, Principal
from tests.conftest import make_attached_policy, make_role, make_user

ALL = ResourceScope.ALL_RESOURCES
ANY = ResourceScope.ANY_RESOURCE
CATALOG = {
    "s3": ["GetObject", "PutObject", "DeleteBucket"],
    "iam": ["PassRole", "CreateUser"],
    "ec2": ["RunInstances"],
}


def _allow(
    actions: list[str] | None = None,
    resources: list[str] | None = None,
    not_actions: list[str] | None = None,
    not_resources: list[str] | None = None,
    conditions: dict[str, object] | None = None,
) -> PolicyStatement:
    return PolicyStatement(
        effect="Allow",
        actions=actions or [],
        resources=resources if resources is not None else ([] if not_resources else ["*"]),
        not_actions=not_actions or [],
        not_resources=not_resources or [],
        conditions=conditions,
    )


def _deny(
    actions: list[str] | None = None,
    resources: list[str] | None = None,
    not_actions: list[str] | None = None,
    conditions: dict[str, object] | None = None,
) -> PolicyStatement:
    return PolicyStatement(
        effect="Deny",
        actions=actions or [],
        resources=resources if resources is not None else ["*"],
        not_actions=not_actions or [],
        conditions=conditions,
    )


def _role(*statements: PolicyStatement, policy_name: str = "pol") -> Principal:
    return make_role(inline_policies=[InlinePolicy(policy_name, PolicyDocument("2012-10-17", list(statements)))])


def _grants(*statements: PolicyStatement) -> EffectiveGrants:
    return EffectiveGrants.of(_role(*statements), CATALOG)


# --- granting_policies: Action patterns -------------------------------------


@pytest.mark.parametrize(
    ("pattern", "action", "granted"),
    [
        ("iam:PassRole", "iam:PassRole", True),
        ("IAM:passrole", "iam:PassRole", True),
        ("iam:Pass*", "iam:PassRole", True),
        ("iam:Pass?ole", "iam:PassRole", True),
        ("iam:*", "iam:PassRole", True),
        ("*", "iam:PassRole", True),
        ("*:*", "iam:PassRole", True),
        ("iam:Get*", "iam:PassRole", False),
        ("s3:*", "iam:PassRole", False),
        ("iam:Pass[Rr]ole", "iam:PassRole", False),
        ("iam:Pass[Rr]ole", "iam:Pass[Rr]ole", True),
    ],
)
def test_action_pattern_grants_matching_action_case_insensitively(pattern: str, action: str, granted: bool) -> None:
    grants = _grants(_allow([pattern]))
    assert bool(grants.granting_policies(action, ALL)) is granted


def test_not_action_grants_every_action_except_the_listed_ones() -> None:
    grants = _grants(_allow(not_actions=["iam:*"]))
    assert grants.granting_policies("ec2:RunInstances", ALL) == {"pol"}
    assert grants.granting_policies("iam:PassRole", ALL) == frozenset()


def test_deny_statement_alone_grants_nothing() -> None:
    assert _grants(_deny(["*"])).granting_policies("iam:PassRole", ANY) == frozenset()


def test_conditional_allow_still_counts_as_a_grant() -> None:
    grants = _grants(_allow(["iam:PassRole"], conditions={"Bool": {"aws:MultiFactorAuthPresent": "true"}}))
    assert grants.granting_policies("iam:PassRole", ALL) == {"pol"}


# --- granting_policies: resource scope ---------------------------------------


@pytest.mark.parametrize(
    ("statement", "all_resources", "any_resource"),
    [
        (_allow(["iam:PassRole"], resources=["*"]), True, True),
        (_allow(["iam:PassRole"], resources=["arn:aws:iam::123456789012:role/app"]), False, True),
        (_allow(["iam:PassRole"], not_resources=["arn:aws:iam::123456789012:role/admin"]), True, True),
    ],
)
def test_resource_scope_decides_whether_a_scoped_grant_counts(
    statement: PolicyStatement, all_resources: bool, any_resource: bool
) -> None:
    grants = _grants(statement)
    assert bool(grants.granting_policies("iam:PassRole", ALL)) is all_resources
    assert bool(grants.granting_policies("iam:PassRole", ANY)) is any_resource


# --- granting_policies: Deny (ADR-0001) --------------------------------------


@pytest.mark.parametrize("scope", [ALL, ANY])
def test_unconditional_deny_on_star_removes_the_grant(scope: ResourceScope) -> None:
    grants = _grants(
        _allow(["iam:*"], resources=["arn:aws:iam::123456789012:*"]), _allow(["iam:*"]), _deny(["iam:PassRole"])
    )
    assert grants.granting_policies("iam:PassRole", scope) == frozenset()
    assert grants.granting_policies("iam:CreateUser", scope) == {"pol"}


def test_unconditional_not_action_deny_removes_every_action_it_does_not_list() -> None:
    grants = _grants(_allow(["*"]), _deny(not_actions=["s3:*"]))
    assert grants.granting_policies("iam:PassRole", ALL) == frozenset()
    assert grants.granting_policies("s3:GetObject", ALL) == {"pol"}


def test_conditional_deny_does_not_remove_the_grant() -> None:
    deny = _deny(["iam:PassRole"], conditions={"Bool": {"aws:SecureTransport": "false"}})
    grants = _grants(_allow(["iam:PassRole"]), deny)
    assert grants.granting_policies("iam:PassRole", ALL) == {"pol"}


def test_deny_on_specific_resource_does_not_remove_the_grant() -> None:
    deny = _deny(["iam:PassRole"], resources=["arn:aws:iam::123456789012:role/admin"])
    grants = _grants(_allow(["iam:PassRole"]), deny)
    assert grants.granting_policies("iam:PassRole", ALL) == {"pol"}


# --- granting_policies: policy sources ---------------------------------------


def test_granting_policies_names_managed_inline_and_group_policies() -> None:
    doc = PolicyDocument("2012-10-17", [_allow(["iam:PassRole"])])
    user = make_user(
        attached_policies=[make_attached_policy(name="managed", document=doc)],
        inline_policies=[InlinePolicy("inline", doc)],
        group_policies=[make_attached_policy(name="group", document=doc)],
    )
    assert EffectiveGrants.of(user).granting_policies("iam:PassRole", ALL) == {"managed", "inline", "group"}


def test_deny_in_one_policy_removes_grant_from_another() -> None:
    user = make_user(
        attached_policies=[make_attached_policy(name="admin", document=PolicyDocument("2012-10-17", [_allow(["*"])]))],
        group_policies=[make_attached_policy(name="guard", document=PolicyDocument("2012-10-17", [_deny(["iam:*"])]))],
    )
    assert EffectiveGrants.of(user).granting_policies("iam:PassRole", ALL) == frozenset()


def test_principal_without_policies_has_no_grants() -> None:
    grants = EffectiveGrants.of(make_role(), CATALOG)
    assert grants.granting_policies("iam:PassRole", ANY) == frozenset()
    assert grants.granted_services(ANY) == frozenset()
    assert grants.is_full_admin() is False


# --- granted_services ----------------------------------------------------------


def test_full_wildcard_grants_every_catalog_service() -> None:
    assert _grants(_allow(["*"])).granted_services(ANY) == {"s3", "iam", "ec2"}


def test_service_pattern_grants_its_service_even_when_catalog_has_no_matching_action() -> None:
    grants = _grants(_allow(["s3:ListAll*", "dynamodb:GetItem"]))
    assert grants.granted_services(ANY) == {"s3", "dynamodb"}


def test_not_action_grants_catalog_services_except_fully_excluded_ones() -> None:
    assert _grants(_allow(not_actions=["iam:*", "s3:GetObject"])).granted_services(ANY) == {"s3", "ec2"}


def test_service_fully_denied_is_not_granted() -> None:
    grants = _grants(_allow(["*"]), _deny(["s3:*"]))
    assert grants.granted_services(ANY) == {"iam", "ec2"}


def test_service_partly_denied_is_still_granted() -> None:
    assert "s3" in _grants(_allow(["s3:*"]), _deny(["s3:DeleteBucket"])).granted_services(ANY)


def test_granted_services_respects_resource_scope() -> None:
    grants = _grants(_allow(["s3:GetObject"], resources=["arn:aws:s3:::bucket/*"]))
    assert grants.granted_services(ANY) == {"s3"}
    assert grants.granted_services(ALL) == frozenset()


def test_granted_services_are_lower_cased() -> None:
    assert _grants(_allow(["S3:GetObject"])).granted_services(ANY) == {"s3"}


# --- is_full_admin ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("statements", "admin"),
    [
        ((_allow(["*"]),), True),
        ((_allow(["*:*"]),), True),
        ((_allow(["*"], resources=["arn:aws:s3:::bucket"]),), False),
        ((_allow(not_actions=["iam:*"]),), False),
        ((_allow(["*"]), _deny(["iam:*"])), False),
        ((_allow(["*"]), _deny(["iam:*"], conditions={"Bool": {"aws:MultiFactorAuthPresent": "false"}})), True),
    ],
)
def test_full_admin_needs_allow_star_on_all_resources_without_unconditional_deny(
    statements: tuple[PolicyStatement, ...], admin: bool
) -> None:
    assert _grants(*statements).is_full_admin() is admin


# --- statement_matches_action ----------------------------------------------------


@pytest.mark.parametrize(
    ("statement", "action", "matches"),
    [
        (_allow(["sts:AssumeRole"]), "sts:assumerole", True),
        (_allow(["sts:Assume*"]), "sts:AssumeRoleWithSAML", True),
        (_allow(not_actions=["sts:AssumeRole"]), "sts:AssumeRoleWithWebIdentity", True),
        (_allow(not_actions=["sts:*"]), "sts:AssumeRole", False),
        (_allow(["sts:Assume[Rr]ole"]), "sts:AssumeRole", False),
        (_allow([]), "sts:AssumeRole", False),
    ],
)
def test_statement_matches_action_via_action_or_not_action(
    statement: PolicyStatement, action: str, matches: bool
) -> None:
    assert statement_matches_action(statement, action) is matches
