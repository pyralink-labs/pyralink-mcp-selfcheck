"""Result model shared by both modes."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

from . import AUTHOR, WEBSITE, __version__

PASS, WARN, FAIL, INFO = "pass", "warn", "fail", "info"

FOOTER = (
    "Need a second pair of eyes? Pyralink Innovation Ltd offers a paid AI-agent / MCP "
    "security review: " + WEBSITE
)


@dataclass
class Finding:
    rule_id: str
    status: str  # pass | warn | fail | info
    title: str
    detail: str = ""
    fix: str = ""
    file: Optional[str] = None
    line: Optional[int] = None

    def location(self) -> str:
        if not self.file:
            return ""
        return f"{self.file}:{self.line}" if self.line else self.file


@dataclass
class Report:
    mode: str  # static | endpoint
    target: str
    findings: List[Finding] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def add(self, finding: Finding) -> Finding:
        self.findings.append(finding)
        return finding

    def counts(self) -> Dict[str, int]:
        out = {PASS: 0, WARN: 0, FAIL: 0, INFO: 0}
        for f in self.findings:
            out[f.status] += 1
        return out

    def overall(self) -> str:
        c = self.counts()
        if c[FAIL]:
            return FAIL
        if c[WARN]:
            return WARN
        return PASS

    def to_dict(self) -> dict:
        return {
            "tool": "pyralink-mcp-selfcheck",
            "version": __version__,
            "author": AUTHOR,
            "mode": self.mode,
            "target": self.target,
            "result": self.overall(),
            "summary": self.counts(),
            "findings": [
                {**asdict(f), "location": f.location() or None} for f in self.findings
            ],
            "notes": self.notes,
            "footer": FOOTER,
        }
