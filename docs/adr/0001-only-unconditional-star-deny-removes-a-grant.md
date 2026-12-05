# Only an Unconditional Deny on `*` removes a Grant

When computing **Effective Grants**, a Deny statement removes a **Grant** only if it has no Condition and its Resource includes `*`. A Deny with a Condition, or one limited to specific resources, is ignored, so the action still counts as granted. Every check uses this same rule.

We cannot evaluate Conditions without the request context, such as the source IP, the MFA state or tags. We also cannot evaluate resource-scoped Denies without knowing which resources a privilege-escalation path or an unused permission would touch. When unsure, the auditor therefore assumes the permission is still granted. That can mean extra findings, but it never hides a real escalation path or unused permission behind a Deny that may not apply.

## Considered Options

- **Any matching Deny removes the Grant.** Rejected. A conditional Deny such as `aws:MultiFactorAuthPresent = false` would silently hide escalation paths that remain reachable with MFA.
- **Each analyzer chooses its own rule.** This is how things worked before the 018-effective-grants feature: privesc used the rule above, unused ignored Deny entirely, and permissions only added a note. Dropped, because the same principal got contradictory answers from different checks.

## Consequences

- Unused-permission findings no longer include actions removed by an Unconditional Deny on `*`.
- A permission that an SCP or permission boundary actually blocks is still reported as granted. This limitation is documented in the README.
