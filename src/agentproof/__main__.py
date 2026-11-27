"""Allow ``python -m agentproof``."""

from agentproof.cli.main import main

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
