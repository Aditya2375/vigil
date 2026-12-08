"""Run Vigil's matrix policy on the Sentinel MCP transport."""

import sys


def main() -> None:
    try:
        from sentinel_sandbox.cli import broker
    except ModuleNotFoundError as exc:
        if exc.name != "sentinel_sandbox":
            raise
        raise SystemExit("Run vigil-broker with the installed Sentinel Sandbox kit.") from exc

    broker.main(args=[*sys.argv[1:], "--module", "mybroker.policy"], prog_name="vigil-broker")


if __name__ == "__main__":
    main()
