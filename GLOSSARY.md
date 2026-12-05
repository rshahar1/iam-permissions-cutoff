# iam-audit

A read-only auditor that finds over-provisioned AWS IAM roles and users and reports what they can do, have not used, or could escalate to.

## Principals and policies

**Principal**:
An IAM role or IAM user in the audited account.
_Avoid_: identity, entity

**Identity Policy**:
A policy that grants permissions to a **Principal**: an attached managed policy, an inline policy, or (for users) a policy of a group the user belongs to.
_Avoid_: permission policy

**Trust Policy**:
The resource policy on a role that says who may assume it. It never grants the role any permissions.
_Avoid_: assume-role policy

**Statement**:
One Effect/Action/Resource/Condition entry of an **Identity Policy** or **Trust Policy**.

## Grants

**Grant**:
An action that an Allow **Statement** of a **Principal**'s **Identity Policies** permits, whether through Action or NotAction. A conditional Allow still counts as a **Grant**.
_Avoid_: permission, entitlement

**Effective Grants**:
The **Grants** of one **Principal** that remain after **Unconditional Denies** are applied. It covers only the principal's own **Identity Policies**, not SCPs, permission boundaries or session policies.
_Avoid_: effective permissions (AWS uses this for the result after SCPs and boundaries), permission set

**Unconditional Deny**:
A Deny **Statement** with no Condition whose Resource includes `*`. It is the only kind of Deny that removes a **Grant**.

**Resource Scope**:
How widely a **Grant** must apply for a question to count it. **All Resources** means Resource `*` or any NotResource. **Any Resource** means any Allow, including one limited to specific resources.

**Action Catalog**:
The bundled list of known IAM actions for each AWS service. It is used to expand a wildcard or NotAction **Grant** into the services it reaches.
_Avoid_: actions map

**Statement Breadth**:
How broad a single **Statement** is as written (full wildcard, service wildcard, NotAction, many actions on all resources), judged without regard to the principal's other policies.
_Avoid_: effective grants (breadth is about how a statement is written, not about what a principal can do)
