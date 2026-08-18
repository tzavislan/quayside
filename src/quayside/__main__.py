"""
Where the application starts: parse the command line, then hand off to `app.run`.

`pyproject.toml` maps the `quayside` GUI script to `main` here, and `python -m quayside` reaches
the same function.

Qt is imported inside `main`, not at module scope. `--help`, `--version` and `--list-scenarios`
answer in milliseconds on any machine that way, including one where the GUI extra was never
installed, and none of the three has any use for a QApplication.

The command line is deliberately small. `--simulated` is the whole of the demo and test story:
with it, the interface runs against a modelled estate — the crowded one by default, nine live
sites — with no host, no credentials, and nothing that can touch a real server.

TAGS: entry-point, configuration, gui, scenario
LINKS:
- src/quayside/app.py — the bootstrap this calls
- src/quayside/controllers/app_controller.py — AppOptions, the record these arguments produce
- src/quayside/core/simulator/scenarios.py — the named estates --scenario chooses between
- pyproject.toml — declares this module's `main` as the `quayside` entry point
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from quayside import __version__
from quayside.controllers.app_controller import DEFAULT_SCENARIO, AppOptions
from quayside.core.simulator import available_scenarios, load_scenario

__all__ = ["build_parser", "list_scenarios", "main", "options_from"]

DESCRIPTION = (
    "Deploy a Next.js site to Windows Server and IIS, on a box that is already hosting "
    "other people's production sites."
)


def build_parser() -> argparse.ArgumentParser:
    """
    Define the command line.

    `--scenario` is constrained to the scenarios that can actually be loaded right now, so a
    typo is answered by argparse with the list of valid names rather than by a stack trace after
    the window has already opened.

    TAGS: entry-point, configuration, validation
    """
    parser = argparse.ArgumentParser(prog="quayside", description=DESCRIPTION)
    parser.add_argument(
        "--version",
        action="version",
        version=f"quayside {__version__}",
    )
    parser.add_argument(
        "--simulated",
        action="store_true",
        help=(
            "run against a modelled server instead of a real one: no host, no credentials, "
            "and nothing that can reach a production box"
        ),
    )
    parser.add_argument(
        "--scenario",
        default=DEFAULT_SCENARIO,
        choices=available_scenarios() or (DEFAULT_SCENARIO,),
        metavar="NAME",
        help=f"which simulated estate to run against (default: {DEFAULT_SCENARIO})",
    )
    parser.add_argument(
        "--list-scenarios",
        action="store_true",
        help="print the available simulated estates and exit",
    )
    return parser


def options_from(args: argparse.Namespace) -> AppOptions:
    """
    Turn parsed arguments into the immutable record the controller is built from.

    TAGS: entry-point, configuration
    """
    return AppOptions(simulated=bool(args.simulated), scenario=str(args.scenario))


def list_scenarios() -> int:
    """
    Print each simulated estate with the sentence that says why it is worth running.

    TAGS: entry-point, scenario, presentation
    """
    names = available_scenarios()
    if not names:
        print("No scenarios are available.")
        return 1
    width = max(len(name) for name in names)
    for name in names:
        print(f"{name.ljust(width)}  {load_scenario(name).summary}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """
    Parse the command line and start the application, returning its exit code.

    TAGS: entry-point, gui, configuration
    """
    args = build_parser().parse_args(None if argv is None else list(argv))
    if args.list_scenarios:
        return list_scenarios()

    # Imported here so that --help, --version and --list-scenarios never construct a QApplication
    # and never require the GUI dependencies to be installed.
    from quayside.app import run

    return run(options_from(args))


if __name__ == "__main__":
    sys.exit(main())
