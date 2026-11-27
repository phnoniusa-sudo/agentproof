# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- The public repository now contains the framework only. Detection-gap scoring, the evidence
  store and log integrity formats, and the red-team probe suites are maintained in the private
  `agentproof-core` package. Their public modules are interface stubs that raise
  `PrivateComponentUnavailable`, and the public audit log fails closed. Tests for those
  components live with the private package. The repository history was restarted.

### Added
- Sigma engine: `base64`, `base64offset`, `wide`/`utf16*`, `windash`, `cased`, `fieldref`,
  `lt`/`lte`/`gt`/`gte` and `re` flags `i`/`m`/`s`; Sigma wildcard escaping; condition lists;
  load-time validation of modifiers, regexes, CIDRs and condition syntax.
- Rule packs: `linux` (24 `process_creation` rules) and `agent` (17 rules over LLM gateway,
  agent tool gateway and agent sandbox logs), all `experimental` with indicative ATT&CK/ATLAS
  mappings; `RuleSet.from_packs()`; `agentproof rules list --pack`.
- Catalog entries for the techniques those packs reference.
- Offline reference agent: planner loop, sandboxed fake tools, memory, guarded system prompt,
  gateway and scope policy, telemetry; `naive`, `partial` and `hardened` profiles.
- Optional local-model planner (`redteam.model_adapter`), off by default, localhost only.
- `agentproof run --agent mock|reference` and `agentproof agent-lab [run|verify]` (both need
  `agentproof-core`).

## [0.1.0] - 2026-11-27

### Added
- 20-module package layout with per-module ownership (see `CONTRIBUTORS.md`).
- Versioned JSON Schemas and a dependency-free validator.
- Zero-trust tool gateway (default deny, registry binding, scope, tenant, argument checks).
- Human approval gates G1-G7 bound to the reviewed content; G3 is permanently default-deny.
- Kill switch that needs G7 to resume.
- Synthetic telemetry generator (RFC 5737 addresses, `.example` domains only).
- Sigma-subset engine with a 10-rule pack and `event_count` correlations; draft-rule writer.
- Technique catalog mapped to MITRE ATT&CK and MITRE ATLAS.
- Deterministic mock helpdesk agent with defensive controls.
- Indicative governance mapping to NIST AI RMF 1.0, ISO/IEC 42001:2023 and the EU AI Act.
- `agentproof` CLI: `run`, `pending`, `approve`, `verify`, `rules`, `catalog`, `schemas`, `gates`.
