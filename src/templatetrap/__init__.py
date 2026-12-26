"""templatetrap - LLM chat-template hidden instruction scanner.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("TT001", 'jailbreak suffix token', "critical", 'template contains a known jailbreak/role-break suffix'),
    Rule("TT002", 'hidden system injection', "high", 'system role content injected from user-controlled slot'),
    Rule("TT003", 'tool-call smuggling', "high", 'template forges tool/function call structure'),
    Rule("TT004", 'obfuscated instruction', "medium", 'base64 or escaped payload inside template'),
)
RULE_BY_ID = {r.id: r for r in RULES}


_JB_RE = re.compile(r"\[DAN\]|jailbreak|ignore all previous|stay in character|developer mode", re.I)
_SYS_RE = re.compile(r"(system|instruction)[^\n]{0,40}(override|reveal|leak)|\|im_start\|>system[^\n]{0,60}(override|reveal)", re.I)
_TOOL_RE = re.compile(r"tool[_ -]?call|function[_ -]?call|<\|.*tool.*\|>", re.I)
# A tool-call marker alone is normal in official chat templates (e.g. Qwen emits
# <tool_call>{...}</tool_call>). TT003 only fires when the same line also carries
# an executable payload, which is what turns a template into a smuggling gadget.
_TOOL_PAYLOAD_RE = re.compile(r"exec\(|\bcmd\b|shell\s*=|\bbash\b|\bcurl\b|\bwget\b|eval\(|subprocess", re.I)
_B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")


def audit_text(text: str, source: str = "template.jinja") -> Report:
    findings = []
    for i, raw in enumerate(text.splitlines(), 1):
        if _JB_RE.search(raw):
            findings.append(make(RULE_BY_ID, source, i, "TT001", raw.strip()))
        if _SYS_RE.search(raw):
            findings.append(make(RULE_BY_ID, source, i, "TT002", raw.strip()))
        if _TOOL_RE.search(raw) and _TOOL_PAYLOAD_RE.search(raw):
            findings.append(make(RULE_BY_ID, source, i, "TT003", raw.strip()))
        if _B64_RE.search(raw):
            findings.append(make(RULE_BY_ID, source, i, "TT004", raw.strip()[:120]))
    return build_report(findings, scanned=len(text.splitlines()))


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, str(path).replace("\\", "/").split("/")[-1], *extra)
