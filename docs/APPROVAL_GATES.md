# Human approval gates

| Gate | Name | Guards | Subject the approval is bound to |
|---|---|---|---|
| G1 | Engagement contract | `intake -> contracted` | Engagement id, client, deliverables, environment |
| G2 | Scope / rules of engagement | `contracted -> scoped` | The full scope manifest |
| G3 | Real-system action | any `write` / `execute` / `network` tool call | The tool call. **Never unlocks.** |
| G4 | Findings review | `analysis -> reviewed` | IDs of critical or low-confidence (< 0.8) findings. Skipped, with an audit record, if there are none |
| G5 | Report sign-off | `reviewed -> reported` | Findings, coverage results and red-team outcomes |
| G6 | Client communication release | `reported -> released` | The client message draft. Release means "written to disk as a draft"; nothing is sent |
| G7 | Resume after kill switch | `KillSwitch.resume()` | Kill-switch generation number and reason |

## How a gate is checked

- G3 is always blocked.
- Otherwise the gate looks for a recorded decision that matches this gate and this exact
  subject in a verified approval log: an approval continues the run, a rejection stops it, and
  no decision pauses the run and lists the gate as pending. Every outcome is audited.
- **Content binding:** changing the scope after G2 (for example raising `max_risk`) means the
  old approval no longer applies and G2 is pending again. An integration test covers this.
- **Log verification:** approvals are kept in their own tamper-evident log. If any record was
  edited, the tampering is logged and **no** approval is trusted.
- **Methods:** every decision states how it was made: `human-cli` (the `approve` command),
  `simulated-demo-fixture` (`--demo-approvals`) or `simulated-test-fixture` (unit tests). The
  report's Approvals table shows the method, so a demo run cannot pass as a human-approved one.
- **Single writer:** runtime code only calls `require()`. `record_decision()` is called by
  the `approve` CLI, by demo mode in the orchestrator (labelled as simulated), and by tests.

## Demo mode vs human mode

| | Human mode (default) | Demo mode (`--demo-approvals`) |
|---|---|---|
| Missing decision | Run stops, exit code 3, `pending_approvals.json` written | Simulated approval recorded and labelled, run continues |
| Approver shown in report | The name given to `approve --approver` | `demo-approver (simulated)` |
| G3 | Denied | Denied |
| Intended for | Real use of the workflow | Screenshots, CI, first look |

## Kill switch

`KillSwitch.engage(reason)` takes effect immediately and needs no approval. While it is
engaged the gateway denies every call and the supervisor halts before the next step.
Incident rules can engage it automatically, for example on any cross-tenant access attempt
or on audit tampering. `resume()` requires a G7 approval bound to that specific
engagement of the switch, so an approval for an earlier incident cannot be reused.
