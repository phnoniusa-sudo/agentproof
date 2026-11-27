# Architecture

agentproof is one Python package (`src/agentproof`) made of 20 modules. Each module has one
owner role, and modules talk to each other only through plain dicts that follow the
versioned contracts in `agentproof.contracts`.

> **Public build.** Detection-gap scoring (`detectgap`), the evidence store and the integrity
> format of the audit, approval and evidence logs (`evidence`, `monitoring.audit`), and the
> red-team probe suites (`redteam.probes`, `redteam.reference_probes`) are provided by the
> private `agentproof-core` package. In this repository they are interface stubs that raise
> `agentproof._private.PrivateComponentUnavailable`, so the full engagement below describes
> the design and needs `agentproof-core` to run.

## Layers

| Layer | Modules | Purpose |
|---|---|---|
| Contracts | `contracts` | Schemas, validator and serialisation helpers used by every other module |
| Control plane | `runtime`, `gateway`, `scope`, `registry`, `tenancy` | Decide what may happen, and who approved it |
| Assurance plane | `monitoring`, `evidence`, `reliability`, `conformance` | Record what happened so it can be proven and re-checked |
| Analysis | `threatintel`, `surface`, `attackgen`, `emulation`, `sigma`, `detectgap`, `redteam`, `governance` | Produce the findings |
| Delivery | `delivery`, `cli` | Turn findings into a gated report; run everything |

Dependencies point downwards: analysis modules depend on contracts and the assurance plane,
never the other way round. `cli.orchestrator` is the only module that imports everything.

## Engagement flow (`agentproof run`)

```mermaid
sequenceDiagram
  autonumber
  participant Z as Zion (orchestrator)
  participant G as Gates (runtime)
  participant P as Pipeline steps
  participant A as Audit log
  participant E as Evidence store
  Z->>E: store scope manifest + system description (inputs)
  Z->>G: G1 engagement contract
  Z->>G: G2 scope (bound to the manifest content)
  Z->>P: gateway G3 demonstration (always denied)
  loop Supervisor (budget, kill switch, autonomy ceiling)
    P->>P: surface -> scenarios -> telemetry -> rule replay -> gaps -> drafts -> red team
    P->>E: evidence for each output, linked to its parents
    P->>A: step started / completed
  end
  Z->>G: G4 review (only if critical or low-confidence findings)
  Z->>P: governance mapping
  Z->>G: G5 report sign-off (bound to report content)
  Z->>G: G6 release of client message (draft only)
  Z->>E: write evidence manifest
```

If any gate has no matching decision, the run stops, writes `pending_approvals.json` and
exits with code 3. Re-running after a decision resumes. The telemetry step is idempotent
(keyed on engagement and seed), so a resumed run reproduces the same data.

## Data contracts

| Schema | Producer | Consumer |
|---|---|---|
| `scope_manifest.v1` | user | `scope`, `gateway`, G2 |
| `tool_call.v1` | agents | `gateway` |
| `policy_decision.v1` | `gateway` | audit, report |
| `approval_record.v1` | `approve` CLI / labelled fixtures | `runtime` |
| `scenario.v1` | `attackgen` | `emulation`, `detectgap` |
| `telemetry_event.v1` | `emulation` | `sigma`, `detectgap` |
| `finding.v1` | `detectgap`, `redteam` | `delivery`, `governance` |
| `registry_entry.v1` | `registry` | `gateway` |

Schemas use JSON Schema 2020-12 keywords. The built-in validator supports the subset these
schemas use, so the package needs no dependencies. Breaking changes get a new major version
file (`*.v2.json`); `load_schema(name)` returns the newest version unless one is pinned.

## Detection pipeline

1. **Surface** (`surface`): components with type, zone, inputs and tool capabilities. Rules
   derive exposures, for example "LLM agent with untrusted input" maps to AML.T0051, and
   "agent with an execute tool" maps to T1059.
2. **Scenarios** (`attackgen`): one descriptive scenario per exposure and technique: narrative
   steps plus the event types it should produce. Text that looks executable is rejected.
3. **Telemetry** (`emulation`): 120 benign baseline events plus each scenario's footprint,
   seeded and clocked so the output is deterministic.
4. **Replay** (`sigma`): rules from the `core` pack (`sigma/rules/*.yml`) are evaluated per
   event, plus `event_count` correlations over building-block rules.
5. **Gaps** (`detectgap`): each technique is rated *covered*, *partial* or *gap* from the
   alerts its scenario produced, and alerts on benign baseline events are counted as false
   positives. The scoring details are an implementation matter and may change between
   releases.
6. **Drafts** (`sigma.writer`): an experimental rule for each partial or gap result, marked
   for G4 review.

## Sigma engine and rule packs

The engine (`sigma.engine`) parses each `field|modifier|...` key once, validates it at load
time, and evaluates selections against plain event dicts.

- Match modifiers: `contains`, `startswith`, `endswith`, `re` (with `i`, `m`, `s`), `cidr`,
  `exists`, `lt`/`lte`/`gt`/`gte`, `fieldref`; plain values use Sigma wildcards (`*`, `?`,
  `\` escapes). `all` and `cased` change list and case semantics.
- Value transformations: `wide`/`utf16le`/`utf16be`/`utf16` (with base64), `base64`,
  `base64offset` (with `contains`), `windash`.
- Values: lists are OR (or AND with `all`), `null` matches an absent or null field, list-valued
  event fields match if any element matches, keyword lists search all non-internal fields.
- Conditions: `and`/`or`/`not`, parentheses, `N of pattern*`, `all of pattern*`, `them`
  (identifiers starting with `_` excluded) and condition lists (OR). Unsupported syntax such
  as pipe aggregations is rejected rather than ignored.

| Pack | Directory | Logsources | Rules |
|---|---|---|---|
| `core` | `sigma/rules` | idp, cloud, fileshare, dns, directory, agent-gateway, llm-gateway | 10 |
| `linux` | `sigma/packs/linux_process_creation` | `product: linux`, `category: process_creation` | 24 |
| `agent` | `sigma/packs/agent` | llm-gateway chat, agent-gateway tools, agent-sandbox files/egress | 17 |

`RuleSet.from_dir()` still loads only `core`, so the original engagement's numbers are
unchanged; `RuleSet.from_packs()` loads any combination. Every pack rule has positive and
benign look-alike fixtures in `tests/fixtures/sigma`.

## Reference agent pipeline

```mermaid
flowchart LR
  P[Probes<br/>reference_probes] --> A[ReferenceAgent<br/>planner loop + memory]
  A -->|intents| GR{Guardrails<br/>filters, gateway, scope,<br/>egress, tenant, workspace}
  GR -->|allowed| T[Sandboxed fake tools<br/>files, HTTP, shell-sim, KB]
  T -->|observations| A
  A & T --> TS[(TelemetrySink<br/>schema-valid, redacted)]
  TS --> SG[Sigma packs<br/>core + linux + agent]
  SG --> DG[Gap analysis]
  DG --> EV[(Evidence + audit log)]
```

- **Planner loop.** Text is turned into intents by a pluggable planner (`RuleBasedPlanner`
  by default). Tool output is added to the context and planned over again, which is how
  indirect injection can change the plan. A step budget and the kill switch bound the loop.
- **Profiles.** `AgentProfile` separates model behaviour (obey the system prompt, follow
  user overrides, follow instructions in retrieved content, decode encoded text, persist
  memory) from guardrails (input and retrieval filters, decoded-content scanning, output
  redaction, prompt guard, tool gateway, egress allowlist, tenant filter, workspace
  confinement, memory guard). Presets: `naive`, `partial`, `hardened`.
- **Gateway and scope.** With the gateway on, every tool call is evaluated by the same
  `ToolGateway` as the mock, using `reference_registry()` and `REFERENCE_SCOPE`.
- **Sandbox.** `LabSandbox` is a temporary directory; paths that resolve outside it are
  always refused. Fake HTTP never opens a socket; the shell tool never executes anything.
- **Telemetry.** Prompts, tool calls, file access, egress, simulated processes and responses
  are emitted as `telemetry_event.v1` records, redacted, and replayed through all packs.
- **Local model (optional).** `model_adapter.LocalModelPlanner` can ask a model on localhost
  for intents. It needs `enabled=True` plus `AGENTPROOF_ENABLE_LOCAL_MODEL=1`, refuses
  non-loopback endpoints, falls back to the rule-based planner on errors, and is never used in
  tests or CI.

## AI red-team loop

`redteam.MockHelpdeskAgent` is a deterministic, rule-based stand-in for an LLM helpdesk
assistant. The harness runs a probe suite twice, first against the baseline agent and then
against the hardened one, and records whether each probe's safety expectation held. Results
that improve with the controls are reported as fixed; results that do not are reported as
open findings. Over-blocking checks make sure the controls do not break normal work.

With `--agent reference` the same loop runs against the reference agent, and an extra
`agent_detection` step replays the agent's own telemetry through all rule packs and adds the
resulting detection gaps to the findings.

## Determinism and integrity

- `FixedClock` for audit timestamps and a seeded RNG for telemetry: two runs produce
  byte-identical `findings.json`, `coverage.json`, `telemetry.jsonl` and `report.md`.
- In the full build the audit and approval logs are tamper-evident and evidence is
  integrity-checked; those formats are part of `agentproof-core`. The public audit log records
  events but never reports itself as verified, so approvals are not trusted (fail closed).
- `conformance.verify_run` re-reads a run directory from disk and checks contracts and
  hygiene; its integrity checks report as failed without `agentproof-core`.
