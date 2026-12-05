# JSON schema delta: Effective Grants

None. `schema_version` stays `1.0.0`; no field, category or metadata key changes.

Behaviour change: `unused_permission` findings no longer list actions (or services) that an unconditional `Deny`
listing `"*"` as a resource removes. Consumers see the same shape, with fewer entries.
