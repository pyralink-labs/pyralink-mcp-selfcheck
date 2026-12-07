"""Text and JSON rendering."""
from __future__ import annotations

import json
import textwrap

from . import AUTHOR, __version__
from .models import FAIL, FOOTER, INFO, PASS, WARN, Report

_LABEL = {PASS: "PASS", WARN: "WARN", FAIL: "FAIL", INFO: "INFO"}
_COLOUR = {PASS: "32", WARN: "33", FAIL: "31", INFO: "36"}


def _wrap(prefix: str, text: str, width: int = 100) -> str:
    lines = text.strip().splitlines() or [""]
    out = []
    for i, line in enumerate(lines):
        lead = prefix if i == 0 else " " * len(prefix)
        out.append(
            textwrap.fill(
                line, width=width, initial_indent=lead,
                subsequent_indent=" " * len(prefix), break_long_words=False,
                break_on_hyphens=False,
            ) or lead.rstrip()
        )
    return "\n".join(out)


def render_text(report: Report, colour: bool = False) -> str:
    def tag(status: str) -> str:
        label = f"[{_LABEL[status]}]"
        return f"\033[{_COLOUR[status]}m{label}\033[0m" if colour else label

    order = {FAIL: 0, WARN: 1, INFO: 2, PASS: 3}
    findings = sorted(report.findings, key=lambda f: (order[f.status], f.rule_id))
    lines = [
        f"Pyralink MCP self-check v{__version__}",
        f"Mode: {report.mode}    Target: {report.target}",
        "=" * 72,
    ]
    for f in findings:
        lines.append(f"{tag(f.status)} {f.rule_id}  {f.title}")
        if f.location():
            lines.append(f"       Where: {f.location()}")
        if f.detail:
            lines.append(_wrap("       Why:   ", f.detail))
        if f.fix and f.status in (WARN, FAIL):
            lines.append(_wrap("       Fix:   ", f.fix))
        lines.append("")
    for n in report.notes:
        lines.append(_wrap("Note: ", n))
    if report.notes:
        lines.append("")
    c = report.counts()
    lines.append("-" * 72)
    lines.append(
        f"Summary: {c[FAIL]} fail, {c[WARN]} warn, {c[PASS]} pass, {c[INFO]} info"
        f"   ->  overall: {_LABEL[report.overall()]}"
    )
    lines.append("")
    lines.append(_wrap("", FOOTER))
    lines.append(f"Free and MIT-licensed. Built by {AUTHOR}.")
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2)
