# Tasks: Effective Grants

- [x] T001 Add `GLOSSARY.md` terms and ADR-0001 (Deny rule)
- [x] T002 Add `group_policies` to `make_user` in `tests/conftest.py`
- [x] T003 Write `tests/unit/test_grants.py` (table-driven, public interface only); confirm it fails
- [x] T004 Add `test_unused_skips_action_removed_by_unconditional_deny` and a never-accessed-service variant; add a trust `[` pattern test; confirm they fail
- [x] T005 Deepen `analyzers/grants.py`: `ResourceScope`, statement helpers, `EffectiveGrants`
- [x] T006 Migrate `privesc.py` to `EffectiveGrants`
- [x] T007 Migrate `unused.py` to `EffectiveGrants`
- [x] T008 Use the public statement helpers in `permissions.py` and `trust.py`
- [x] T009 README: Deny rule in Known Limitations and the unused section; project layout entry for grants.py; CLAUDE.md architecture note
- [x] T010 Run ruff, mypy (strict), pytest with coverage, benchmarks, pip-audit and the emulator smoke test
- [ ] T011 Verify CI passes on the pull request
