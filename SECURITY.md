# Security policy

## Scope of this project

agentproof is an **offline lab**. By design it:

- uses only synthetic data, fictional organisations, RFC 5737 documentation IP ranges and
  reserved `.example` domains;
- contains no exploit code, payloads or procedures - attack scenarios are descriptive text;
- never opens network connections, executes shell commands or changes real accounts. Tools
  such as `shell-exec`, `http-fetch` and `account-admin` exist only as registry entries so the
  gateway can demonstrate denying them; there is no executor behind them;
- uses a deterministic, rule-based mock in place of a language model.

The planted value `LAB-FAKE-TOKEN-0000-DEMO-7F3A` is a fake test secret used to measure
leakage. It grants access to nothing.

## Reporting a vulnerability

Please use GitHub's **private vulnerability reporting** on this repository
(Security tab -> "Report a vulnerability"). Do not open a public issue for security
problems. This is a personal project maintained on a best-effort basis.

Useful reports include: a way to make the gateway allow a call it should deny, an approval
that unlocks a gate without a matching subject hash, an undetected edit to the audit or
approval chain, or synthetic output that leaks the planted secret past the controls.

## Supported versions

Only the latest release on `main` receives fixes.
