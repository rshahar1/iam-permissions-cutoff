# Implementation Plan: Effective Grants

**Branch**: `018-effective-grants` | **Date**: 2026-12-05 | **Spec**: [spec.md](spec.md)

## Technical Context

Python 3.12, stdlib only, no new AWS calls. `analyzers/grants.py` is deepened from 27 to roughly 150 lines.
`analyzers/privesc.py`, `unused.py`, `permissions.py` and `trust.py` lose their private copies of grant logic.
Reporters, collectors, models, the pipeline and the CLI are untouched.

## Design

- `ResourceScope` enum: `ALL_RESOURCES`, `ANY_RESOURCE`.
- Public statement helpers, used by `permissions.py` and `trust.py`:
  - `action_matches(patterns, action)`
  - `statement_matches_action(statement, action)`
  - `grants_all_actions(statement)`
  - `applies_to_all_resources(statement)`
  - `is_unconditional_deny(statement)`
- `EffectiveGrants.of(principal, catalog=None)` walks managed, inline and group policies once. It is the only place
  that walks a principal's policies. Its queries:
  - `granting_policies(action, scope) -> frozenset[str]`: empty when the action is not granted or is removed by an
    Unconditional Deny. Cached per (action, scope).
  - `granted_services(scope) -> frozenset[str]`: lower-cased service namespaces in which at least one probe action is
    granted. Probes are the catalog's actions plus the action patterns literally written in Allow statements. Matching
    a pattern against itself makes `s3:Get*` count for `s3`, while a Deny on `s3:*` removes it.
  - `is_full_admin() -> bool`.
- `unused.py` drops `ServiceGrant`, `_split_by_service`, `_grants_for_statement`, `_extract_service_grants` and
  `_ALL_ACTIONS`. It asks `granting_policies(f"{service}:{action}", ANY_RESOURCE)` for each tracked action, and
  `granted_services(ANY_RESOURCE)` for the never-accessed check.
- `privesc.py` drops `_Source`, `_sources`, `_is_effective_deny`, `_granting_policies` and `_is_full_admin`, and keeps
  only its rule table and the rule-to-finding mapping.
- `trust.grants_assume` uses `statement_matches_action` (fixing the `[` escape).
- Contract: [contracts/json-schema-delta.md](contracts/json-schema-delta.md) (no change).

## Constitution Check

| Principle | Status | Notes |
|-----------|--------|-------|
| I. Code Quality | PASS | Removes 3 policy walks, 3 matchers and 2 `_ALL_ACTIONS` copies (duplication rule); typed, documented; functions ≤ 40 lines; grants.py ~150 lines. |
| II. Security | PASS | Read-only, no new AWS calls or permissions. Deny rule is conservative (ADR-0001): never hides a finding behind a Deny that may not apply. |
| III. Testing | PASS | Test-first `test_grants.py` through the public interface; existing analyzer tests kept as regression net; new unused-deny and trust-`[` tests; no business logic mocked. |
| IV. UX Consistency | PASS | Same CLI and JSON schema; the only output change is fewer unused findings for actions denied on `*` (documented). |
| V. Performance | PASS | One walk per principal, cached per action; catalog is 20 services / 251 actions; benchmark tests must still pass. |
