"""``agentproof`` command-line interface.

Owner role: Zion
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from agentproof import __version__
from agentproof._private import PrivateComponentUnavailable
from agentproof.cli.agent_pipeline import run_agent_lab, verify_agent_lab
from agentproof.cli.orchestrator import AGENTS, run_lab
from agentproof.conformance import verify_run
from agentproof.contracts import list_schemas, load_schema, SchemaValidator
from agentproof.emulation import read_jsonl
from agentproof.monitoring import AuditChain
from agentproof.runtime import APPROVAL_METHODS, GATES, ApprovalStore
from agentproof.sigma import RuleSet, available_packs
from agentproof.threatintel import default_catalog


def _cmd_run(args: argparse.Namespace) -> int:
    result = run_lab(args.out, args.scope, args.system, "demo" if args.demo_approvals else "none", args.seed,
                     args.agent)
    if result.status == "awaiting_approval":
        print(f"Run paused at a human approval gate. Pending decisions written to {args.out}/pending_approvals.json")
        for p in result.pending:
            print(f"  {p['gate']} ({p['gate_name']}) subject={p['subject_id']} hash={p['subject_hash'][:16]}...")
        print("Record a decision with `agentproof approve --run-dir DIR --gate G? --approver NAME`, then re-run.")
        return 3
    if result.status == "rejected":
        print(f"Run stopped: gate {result.summary['gate']} was rejected by a human reviewer.")
        return 5
    if result.status != "completed":
        print(f"Run {result.status}: {json.dumps(result.summary, default=str)}")
        return 4
    s = result.summary
    print(f"Run completed: {args.out}")
    print(f"  detection coverage : {s['coverage_pct']}% {s['coverage_counts']}")
    print(f"  red team failures  : baseline {s['redteam_baseline_failures']}, with controls {s['redteam_hardened_failures']}")
    print(f"  findings           : {s['findings_total']} ({s['findings_open']} open)")
    print(f"  draft rules        : {s['draft_rules']}")
    print(f"  evidence objects   : {s['evidence_objects']}")
    print(f"  audit              : {s['audit_records']} records, {s['audit_chain']}")
    if "agent" in s:
        print(f"  agent under test   : {s['agent']} ({s['agent_events']} agent events, {s['agent_alerts']} alerts, "
              f"agent coverage {s['agent_coverage_pct']}% {s['agent_coverage_counts']})")
    print(f"  approvals mode     : {s['approvals_mode']}")
    print(f"  report             : {os.path.join(args.out, 'report.md')}")
    return 0


def _cmd_pending(args: argparse.Namespace) -> int:
    path = os.path.join(args.run_dir, "pending_approvals.json")
    if not os.path.exists(path):
        print("No pending approvals.")
        return 0
    with open(path, encoding="utf-8") as fh:
        pending = json.load(fh)
    if not pending:
        print("No pending approvals.")
    for p in pending:
        print(json.dumps(p, indent=2))
    return 0


def _cmd_approve(args: argparse.Namespace) -> int:
    with open(os.path.join(args.run_dir, "pending_approvals.json"), encoding="utf-8") as fh:
        pending = [p for p in json.load(fh) if p["gate"] == args.gate]
    if args.subject_id:
        pending = [p for p in pending if p["subject_id"] == args.subject_id]
    if len(pending) != 1:
        print(f"Expected exactly one pending {args.gate} item, found {len(pending)}.", file=sys.stderr)
        return 2
    item = pending[0]
    audit = AuditChain(os.path.join(args.run_dir, "audit.jsonl"))
    store = ApprovalStore(audit, os.path.join(args.run_dir, "approvals.jsonl"))
    if args.gate == "G3":
        print("G3 decisions can be recorded but never unlock anything: the lab has no real-system executor.")
    store.record_decision(item["gate"], item["subject_id"], item["subject_hash"], args.approver, args.role,
                          "human-cli", "reject" if args.reject else "approve", args.note or "")
    print(f"Recorded {'rejection' if args.reject else 'approval'} for {item['gate']} {item['subject_id']} "
          f"bound to sha256 {item['subject_hash'][:16]}...")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    results = verify_run(args.run_dir)
    for r in results:
        print(f"[{'PASS' if r.passed else 'FAIL'}] {r.name}: {r.detail}")
    return 0 if all(r.passed for r in results) else 1


def _cmd_rules(args: argparse.Namespace) -> int:
    if args.rules_dir and args.pack:
        print("use either --rules-dir or --pack", file=sys.stderr)
        return 2
    if args.pack:
        rules = RuleSet.from_packs(None if args.pack == ["all"] else args.pack)
    else:
        rules = RuleSet.from_dir(args.rules_dir)
    if args.action == "list":
        for rule in rules.rules:
            print(f"{rule.id:8} {rule.level:13} {','.join(rule.tags):22} {rule.title}")
        return 0
    if not args.events:
        print("--events is required for 'rules test'", file=sys.stderr)
        return 2
    for alert in rules.evaluate(read_jsonl(args.events)):
        print(f"{alert.rule_id:8} {alert.level:9} {len(alert.event_ids):4} events  {alert.title}")
    return 0


def _cmd_agent_lab(args: argparse.Namespace) -> int:
    if args.action == "verify":
        checks = verify_agent_lab(args.out)
        for name, ok, detail in checks:
            print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")
        return 0 if all(ok for _, ok, _ in checks) else 1
    profiles = [p.strip() for p in args.profiles.split(",") if p.strip()]
    s = run_agent_lab(args.out, profiles)
    print(f"Agent lab completed: {args.out}")
    print(f"  probes             : {s['probes']} per profile; failures {s['probe_failures']}")
    print(f"  telemetry          : {s['events']} events -> {len(s['rules_fired'])} rules fired")
    print(f"  agent coverage     : {s['coverage_pct']}% {s['coverage_counts']}")
    print(f"  benign-probe FPs   : {len(s['false_positive_alerts'])}")
    print(f"  evidence / audit   : {s['evidence_objects']} objects, {s['audit_records']} records, {s['audit_chain']}")
    return 0


def _cmd_catalog(_args: argparse.Namespace) -> int:
    for t in default_catalog().all():
        print(f"{t.technique_id:10} {t.framework:7} {t.tactic:20} {t.name}")
    return 0


def _cmd_schemas(args: argparse.Namespace) -> int:
    if args.action == "list":
        print("\n".join(list_schemas()))
        return 0
    if not (args.name and args.file):
        print("usage: agentproof schemas validate NAME FILE", file=sys.stderr)
        return 2
    with open(args.file, encoding="utf-8") as fh:
        doc = json.load(fh)
    issues = SchemaValidator(load_schema(args.name)).issues(doc)
    for issue in issues:
        print(f"{issue.path or '/'}: {issue.message}")
    print("valid" if not issues else f"{len(issues)} issue(s)")
    return 0 if not issues else 1


def _cmd_gates(_args: argparse.Namespace) -> int:
    for gate, name in GATES.items():
        print(f"{gate}  {name}")
    print("approval methods: " + ", ".join(APPROVAL_METHODS))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agentproof", description="Offline AI-agent assurance and detection-engineering lab")
    parser.add_argument("--version", action="version", version=f"agentproof {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("run", help="run the full lab engagement")
    p.add_argument("--out", default="runs/latest", help="run directory (default: runs/latest)")
    p.add_argument("--scope", help="scope manifest JSON (default: bundled example)")
    p.add_argument("--system", help="system description JSON (default: bundled example)")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--demo-approvals", action="store_true",
                   help="auto-record SIMULATED approvals (labelled as such) instead of pausing at gates")
    p.add_argument("--agent", choices=AGENTS, default="mock",
                   help="system under test for the red-team step: the rule-based mock (default) or the "
                        "tool-using reference agent")
    p.set_defaults(func=_cmd_run)

    p = sub.add_parser("pending", help="list approvals a run is waiting for")
    p.add_argument("--run-dir", required=True)
    p.set_defaults(func=_cmd_pending)

    p = sub.add_parser("approve", help="record a human approval decision")
    p.add_argument("--run-dir", required=True)
    p.add_argument("--gate", required=True, choices=sorted(GATES))
    p.add_argument("--subject-id")
    p.add_argument("--approver", required=True)
    p.add_argument("--role", default="engagement-lead")
    p.add_argument("--note")
    p.add_argument("--reject", action="store_true")
    p.set_defaults(func=_cmd_approve)

    p = sub.add_parser("verify", help="re-verify a finished run (hashes, contracts, hygiene)")
    p.add_argument("--run-dir", required=True)
    p.set_defaults(func=_cmd_verify)

    p = sub.add_parser("rules", help="list rules or test them against a JSONL event file")
    p.add_argument("action", choices=["list", "test"])
    p.add_argument("--events")
    p.add_argument("--rules-dir")
    p.add_argument("--pack", nargs="+", choices=available_packs() + ["all"],
                   help="bundled rule pack(s) to use instead of --rules-dir (default: core pack)")
    p.set_defaults(func=_cmd_rules)

    p = sub.add_parser("agent-lab", help="run the reference agent end to end (probes -> telemetry -> rules -> gaps)")
    p.add_argument("action", choices=["run", "verify"], nargs="?", default="run")
    p.add_argument("--out", default="runs/agent-lab")
    p.add_argument("--profiles", default="naive,hardened", help="comma-separated: naive, partial, hardened")
    p.set_defaults(func=_cmd_agent_lab)

    p = sub.add_parser("catalog", help="list the technique catalog")
    p.set_defaults(func=_cmd_catalog)

    p = sub.add_parser("schemas", help="list or validate against data contracts")
    p.add_argument("action", choices=["list", "validate"])
    p.add_argument("name", nargs="?")
    p.add_argument("file", nargs="?")
    p.set_defaults(func=_cmd_schemas)

    p = sub.add_parser("gates", help="describe the human approval gates")
    p.set_defaults(func=_cmd_gates)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except PrivateComponentUnavailable as exc:
        print(f"agentproof: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
