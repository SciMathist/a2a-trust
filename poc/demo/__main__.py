"""Command line of the PoC: ``python -m demo <command>``, run from the ``poc`` folder."""

from __future__ import annotations

import argparse
import shutil
import sys
from collections.abc import Sequence

from .ask import AskError, ask
from .audit import audit_side, summary
from .layout import Layout
from .processes import SIDES, ProcessError, plan, start, stop
from .scenarios import SCENARIOS
from .setup import TLS_MODES, Network, public_url, setup


def main(argv: Sequence[str] | None = None) -> int:
    """Run one command; return the exit code."""
    args = _parser().parse_args(argv)
    layout = Layout()
    try:
        return args.run(layout, args)
    except (AskError, ProcessError, FileExistsError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def _parser() -> argparse.ArgumentParser:
    """Build the argument parser."""
    parser = argparse.ArgumentParser(prog="python -m demo", description=__doc__)
    commands = parser.add_subparsers(required=True)
    prepare = commands.add_parser("setup", help="create mock ANS, identities and configs")
    prepare.add_argument("--tls", choices=TLS_MODES, default="none", help="how peers use HTTPS")
    prepare.add_argument(
        "--listen", default="127.0.0.1", help="bind address; 0.0.0.0 for two machines"
    )
    prepare.add_argument("--root-url", help="public URL of the root side, e.g. https://pc-a:9101")
    prepare.add_argument("--invoice-url", help="public URL of the invoice side")
    prepare.add_argument("--ans-url", help="mock ANS URL as the other machine sees it")
    prepare.add_argument(
        "--tls-name", action="append", default=[], help="extra name for the dev TLS certificate"
    )
    prepare.set_defaults(run=_setup)
    run = commands.add_parser("start", help="start mock ANS, both agents and both sidecars")
    run.add_argument("--scripted", action="store_true", help="use the scripted model, no LLM")
    run.add_argument("--side", choices=SIDES, default="both", help="start one machine's share")
    run.set_defaults(run=_start)
    question = commands.add_parser("ask", help="send text to the root agent")
    question.add_argument("text")
    question.set_defaults(run=_ask)
    scenario = commands.add_parser("scenario", help="run one refusal scenario, or all")
    scenario.add_argument("name", choices=[*SCENARIOS, "all"])
    scenario.set_defaults(run=_scenario)
    commands.add_parser("audit", help="audit both ledgers").set_defaults(run=_audit)
    commands.add_parser("stop", help="stop every PoC process").set_defaults(run=_stop)
    commands.add_parser("reset", help="stop, then delete all PoC state").set_defaults(run=_reset)
    return parser


def _setup(layout: Layout, args: argparse.Namespace) -> int:
    """Handle ``setup``."""
    urls = {
        name: url for name, url in (("root", args.root_url), ("invoice", args.invoice_url)) if url
    }
    network = Network(args.tls, args.listen, urls, args.ans_url, tuple(args.tls_name))
    setup(layout, network)
    for side in layout.sides:
        print(f"{side.name}: {side.ans_name}, reached at {public_url(layout, side, network)}")
    if args.tls == "proxy":
        print(f"Caddy config: {layout.caddyfile_path}")
    return 0


def _start(layout: Layout, args: argparse.Namespace) -> int:
    """Handle ``start``."""
    start(layout, plan(layout, "scripted" if args.scripted else "openrouter", args.side))
    print(f"running; logs in {layout.run_dir}")
    print(f"root agent: http://127.0.0.1:{layout.root.agent_port}")
    return 0


def _ask(layout: Layout, args: argparse.Namespace) -> int:
    """Handle ``ask``."""
    print(ask(f"http://127.0.0.1:{layout.root.agent_port}/", args.text))
    return 0


def _scenario(layout: Layout, args: argparse.Namespace) -> int:
    """Handle ``scenario``; exit 1 if any scenario did not get its expected refusal."""
    names = list(SCENARIOS) if args.name == "all" else [args.name]
    outcomes = [SCENARIOS[name](layout) for name in names]
    for outcome in outcomes:
        print(f"{'PASS' if outcome.passed else 'FAIL'}  {outcome.name}: {outcome.detail}")
    if "revoked" in names:
        print("the invoice agent is now revoked; run reset and setup to start again")
    return 0 if all(o.passed for o in outcomes) else 1


def _audit(layout: Layout, args: argparse.Namespace) -> int:
    """Handle ``audit``; exit 1 if either ledger has problems."""
    reports = {side.name: audit_side(layout, side) for side in layout.sides}
    for name, report in reports.items():
        print(f"{name}: {summary(report)}")
        for finding in report.problems:
            print(f"  {finding.code.value} at {finding.where}")
    return 0 if all(r.clean for r in reports.values()) else 1


def _stop(layout: Layout, args: argparse.Namespace) -> int:
    """Handle ``stop``."""
    names = stop(layout)
    print(f"stopped: {', '.join(names)}" if names else "nothing was running")
    return 0


def _reset(layout: Layout, args: argparse.Namespace) -> int:
    """Handle ``reset``: stop, then delete the PoC's keys, configs and ledgers."""
    stop(layout)
    for folder in (".pki", ".sidecar", ".ledger"):
        shutil.rmtree(layout.base / folder / "poc", ignore_errors=True)
    print("PoC state deleted")
    return 0


sys.exit(main())
