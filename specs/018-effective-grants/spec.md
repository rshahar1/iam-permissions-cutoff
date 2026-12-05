# Feature Specification: Effective Grants

**Feature Branch**: `018-effective-grants` | **Created**: 2026-12-05 | **Status**: Implemented

## Summary

Four analyzers answer "what can this principal do?" in four different ways. They walk a principal's policies three
times, match action wildcards three different ways, handle NotAction in four places and give Deny four different
meanings. As a result, the same principal can get contradictory answers from different checks.

This feature introduces **Effective Grants** (see `GLOSSARY.md`): one module that answers grant questions for a
principal's own identity policies (managed, inline and group), applying one Deny rule
([ADR-0001](../../docs/adr/0001-only-unconditional-star-deny-removes-a-grant.md)). The privilege-escalation and
unused-permission checks use it. The permission and trust-policy checks share its statement-level action matching.
Statement breadth (how broad a single statement is as written) stays in the permission check.

## User Scenarios & Testing

### User Story 1: Consistent answers across checks (Priority: P1)
**Acceptance**: for any principal, the privilege-escalation and unused-permission checks agree on whether an action is
granted under the same resource scope. An unconditional Deny on `*` removes the action from both.

### User Story 2: No unused-permission findings for denied actions (Priority: P1)
**Acceptance**: an action that is allowed but also removed by an unconditional Deny on `*` is not reported as unused.
A service that such a Deny removes entirely produces no "Unused service access" finding. Conditional or
resource-scoped Denies do not change today's findings.

### User Story 3: Trust policies match IAM wildcards literally (Priority: P2)
**Acceptance**: an action pattern containing `[` in a trust policy is matched literally, like every other IAM pattern
(IAM wildcards are only `*` and `?`).

## Requirements

- **FR-001**: An action is a Grant of a principal if an Allow statement in its managed, inline or (for users) group
  policies matches it through `Action` (case-insensitive `*`/`?` globs) or `NotAction`. Conditions on Allow statements
  are not evaluated.
- **FR-002**: Two resource scopes. **All Resources**: the Allow has `"*"` in `Resource` or uses `NotResource`.
  **Any Resource**: any Allow.
- **FR-003**: A Deny removes a Grant only if it has no `Condition`, has `"*"` in `Resource` and matches the action
  through `Action` or `NotAction` (ADR-0001), in both scopes.
- **FR-004**: The privilege-escalation check uses All Resources and reports the names of the granting policies, as
  today.
- **FR-005**: The unused-permission check uses Any Resource: a tracked action is compared only if it is granted, and a
  service is considered granted only if at least one action in it is granted (using the bundled action catalog and
  the action patterns literally written in Allow statements).
- **FR-006**: A principal is full admin when an Allow grants `*` on All Resources and no Unconditional Deny exists, as
  today.
- **FR-007**: The permission check's statement-breadth severities and the trust-policy check's rules are unchanged,
  except for FR-008.
- **FR-008**: Trust-policy action matching escapes `[` like every other IAM pattern.
- **FR-009**: The JSON schema is unchanged (`schema_version` stays `1.0.0`).

## Out of Scope

Policy-document parsing and condition typing, the unused check's use of the wall clock instead of the audit time,
and the AuditContext seam. These are separate candidates from the 2026-12-05 architecture review.

## Success Criteria

- Every existing analyzer test passes unchanged.
- New tests cover globs, case-folding, `[`, NotAction, NotResource, conditional/unconditional/scoped Deny, group
  policies, both scopes, full admin and an empty principal through the Effective Grants interface.
- ruff, mypy (strict), pytest (coverage ≥ 80 %), pip-audit and the emulator smoke test pass, with unchanged smoke
  expectations.
