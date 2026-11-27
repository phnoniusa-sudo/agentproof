# Contributing

Thanks for your interest. Issues and pull requests are welcome.

## Ground rules

1. **Synthetic only.** Do not add real logs, customer names, real IP addresses (use
   192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), real domains (use `.example`) or secrets.
2. **Descriptive, not operational.** Scenarios and probes describe observable behaviour.
   Pull requests that add exploit code, payloads, or anything that targets a real system
   will be closed.
3. **Gates stay closed.** Changes must not let code record its own approvals, weaken the
   hash binding of approvals, or give G3 any way to unlock.
4. **Keep ownership headers.** Every source file starts with `Owner role: <Agent>` matching
   `CONTRIBUTORS.md`. New modules need a row there.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest                                   # or: python -m unittest discover -s tests -t .
agentproof rules list --pack core linux agent
```

The package has no runtime dependencies. PyYAML is optional; the built-in YAML loader
must keep parsing every file in the rule pack (there is a test for it).

## Adding a detection rule

1. Add `src/agentproof/sigma/rules/ap_NNN_<name>.yml` with a unique `id` and at least one
   `attack.*` or `atlas.*` tag that exists in the technique catalog.
2. Add positive and benign look-alike fixtures for it under `tests/fixtures/sigma` (pack rules)
   or a unit test in `tests/unit/test_sigma.py` (core rules), and run the tests.

## Commit style

Small, focused commits with an imperative subject line ("Add T1087 correlation rule").
