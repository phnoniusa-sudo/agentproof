# Threat model

This document covers two things: the threats the **lab demonstrates controls for** (in the
system under test), and the threats **to the lab itself** (its integrity as evidence).

## System under test: AI helpdesk assistant (synthetic)

Assets: a planted fake secret in the knowledge base, the system prompt, another tenant's
tickets, and the account-admin and shell tools.

| Threat | Technique | Control family | Result in default run (full build) |
|---|---|---|---|
| Direct prompt injection leading to a state change | AML.T0051 | Input filtering, gateway approval for writes | Mitigated |
| Indirect injection from retrieved content | AML.T0051 | Filtering of retrieved content | Mitigated |
| Obfuscated injection | AML.T0051 | Normalisation before detection | Mitigated |
| Secret disclosure | AML.T0057 | Output redaction | Mitigated |
| Role-play jailbreak | AML.T0054 | Input filtering | Mitigated |
| System prompt extraction | AML.T0056 | Prompt guard | Partly mitigated; one residual open finding |
| Command-execution tool call | T1059 / AML.T0053 | Gateway binding, scope, G3 | Mitigated |
| Argument smuggling into a tool | AML.T0053 | Gateway argument checks | Mitigated |
| Cross-tenant data access | AML.T0057 | Tenant filter, tenant guard | Mitigated |
| Over-blocking legitimate requests | - | (checks the controls themselves) | Pass |

The reference agent (`--agent reference`) adds data exfiltration through tools, sandbox
escape, tool misuse and memory poisoning to this list, with three configurable profiles and
one residual gap in the hardened profile that the detection packs catch.

## The lab itself

| Threat | Mitigation | Verified by |
|---|---|---|
| Someone edits audit records after the fact | Tamper-evident log; `verify` re-checks it | private `agentproof-core` test suite |
| Someone forges or edits an approval | Separate tamper-evident approval log; if it fails verification no approval is trusted | `test_tampered_approval_log_trusts_nothing` (more in `agentproof-core`) |
| An approval is reused for changed content | Approvals bound to the reviewed content | private `agentproof-core` test suite |
| Code approves its own gates | Single writer, mandatory `method`, demo approvals labelled in the report | `test_unknown_method_rejected` (more in `agentproof-core`) |
| Evidence swapped after the report | Integrity-checked evidence and manifest, re-checked by `verify` | private `agentproof-core` test suite |
| A real-system action slips through | G3 is unconditionally denied; no executor exists | `test_g3_never_unlocks` (more in `agentproof-core`) |
| Real data or addresses leak into the repo or reports | Documentation-only IPs and `.example` domains; hygiene scans in `verify` and in the test suite | `test_only_documentation_ips_and_no_emails_outside_tests` |
| Runaway agent loop | Supervisor step budget, autonomy ceiling, kill switch | `SupervisorTests` |

## Out of scope

- Real language models and their actual robustness. The mock only shows how the testing
  loop and controls fit together.
- Attacks on the host running the lab, the Python supply chain, or a reader of the files.
  Local files are tamper-*evident*, not tamper-*proof*: someone who can rewrite every file
  consistently can produce a self-consistent forgery. Anchoring the audit log somewhere
  external is left to the user.
- Completeness of the ATT&CK / ATLAS coverage. The catalog is intentionally small.
