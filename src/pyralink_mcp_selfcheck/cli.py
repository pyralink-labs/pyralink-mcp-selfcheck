"""Command line interface.

Exit codes: 0 = pass/warn only, 1 = at least one FAIL (or WARN with --fail-on warn),
2 = usage error or refused target, 3 = could not reach the endpoint.
"""
from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from . import __version__
from .endpoint import EndpointError, TargetRefused, run_endpoint_checks
from .models import FAIL, WARN
from .report import render_json, render_text
from .static import scan


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pyralink-mcp-selfcheck",
        description="Defensive self-check for MCP servers YOU operate. Static mode reads a local project; "
                    "endpoint mode probes one local endpoint with read-only MCP requests.",
        epilog="Free and MIT-licensed. By Michael O. Adedeji, Pyralink Innovation Ltd (https://pyralink.co.uk).",
    )
    p.add_argument("--version", action="version", version=f"pyralink-mcp-selfcheck {__version__}")
    sub = p.add_subparsers(dest="mode", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", help="machine-readable JSON output")
    common.add_argument("--no-colour", "--no-color", dest="no_colour", action="store_true")
    common.add_argument("--fail-on", choices=["fail", "warn", "never"], default="fail",
                        help="exit non-zero on FAIL (default), on WARN too, or never")

    s = sub.add_parser("static", parents=[common], help="scan a local project directory or config file")
    s.add_argument("path", help="project directory or a single file")
    s.add_argument("--include-tests", action="store_true", help="also scan test/fixture directories")

    e = sub.add_parser("endpoint", parents=[common], help="probe one MCP endpoint you operate (loopback by default)")
    e.add_argument("url", help="e.g. http://127.0.0.1:8000/mcp  (legacy SSE: http://127.0.0.1:8000/sse)")
    e.add_argument("--transport", choices=["auto", "streamable-http", "sse"], default="auto")
    e.add_argument("--bearer-env", metavar="VAR",
                   help="name of an environment variable holding a test bearer token (keeps it out of shell history)")
    e.add_argument("--header", action="append", default=[], metavar="'Name: value'",
                   help="extra credential header, repeatable (visible in shell history; prefer --bearer-env)")
    e.add_argument("--timeout", type=float, default=8.0)
    e.add_argument("--strict", action="store_true",
                   help="treat unauthenticated access on loopback as FAIL instead of WARN")
    e.add_argument("--insecure-tls", action="store_true", help="skip TLS verification (self-signed local certs)")
    e.add_argument("--i-own-this-target", action="store_true",
                   help="REQUIRED to probe a non-loopback host. Only use on servers you own or are authorised to test.")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.mode == "static":
            if not os.path.exists(args.path):
                print(f"error: path not found: {args.path}", file=sys.stderr)
                return 2
            report = scan(args.path, include_tests=args.include_tests)
        else:
            bearer = None
            if args.bearer_env:
                bearer = os.environ.get(args.bearer_env)
                if not bearer:
                    print(f"error: environment variable {args.bearer_env} is empty or unset", file=sys.stderr)
                    return 2
            report = run_endpoint_checks(
                args.url, headers=args.header, bearer=bearer, transport=args.transport, timeout=args.timeout,
                i_own_this_target=args.i_own_this_target, insecure_tls=args.insecure_tls, strict=args.strict)
    except TargetRefused as ex:
        print(f"refused: {ex}", file=sys.stderr)
        return 2
    except EndpointError as ex:
        print(f"error: {ex}", file=sys.stderr)
        return 3

    if args.json:
        print(render_json(report))
    else:
        print(render_text(report, colour=sys.stdout.isatty() and not args.no_colour))
    overall = report.overall()
    if args.fail_on == "never":
        return 0
    if overall == FAIL or (args.fail_on == "warn" and overall == WARN):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
