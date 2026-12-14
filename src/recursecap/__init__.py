"""recursecap - recursion depth cap auditor.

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
    Rule("RC001", 'no depth cap on recursive parser', "critical", 'parser recurses with no max-depth bound'),
    Rule("RC002", 'depth cap set but not enforced', "high", 'cap is declared but enforcement flag is off'),
    Rule("RC003", 'cap above safe ceiling', "medium", 'declared cap exceeds a safe recursion ceiling'),
    Rule("RC004", 'untrusted input drives recursion', "high", 'recursive parser consumes attacker-controlled input'),
)
RULE_BY_ID = {r.id: r for r in RULES}


SAFE_CEILING = 512


def audit_text(text: str, source: str = "parsers.json") -> Report:
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        report = build_report([])
        report.errors.append("input is not valid JSON")
        return report
    parsers = data.get("parsers", [])
    if not isinstance(parsers, list):
        report = build_report([])
        report.errors.append("parsers must be a JSON array")
        return report
    findings = []
    for idx, p in enumerate(parsers, 1):
        if not isinstance(p, dict):
            continue
        if not p.get("recursive"):
            continue
        cap = p.get("max_depth")
        enforced = bool(p.get("enforced"))
        untrusted = str(p.get("input", "")).lower() == "untrusted"
        if cap is None:
            findings.append(make(RULE_BY_ID, source, idx, "RC001", f"{p.get('name')}: recursive max_depth=null"))
        else:
            if not enforced:
                findings.append(make(RULE_BY_ID, source, idx, "RC002", f"{p.get('name')}: max_depth={cap} enforced=false"))
            try:
                if int(cap) > SAFE_CEILING:
                    findings.append(make(RULE_BY_ID, source, idx, "RC003", f"{p.get('name')}: max_depth={cap}"))
            except (ValueError, TypeError):
                report = build_report(findings)
                report.errors.append(f"line {idx}: max_depth not an integer")
        if untrusted:
            findings.append(make(RULE_BY_ID, source, idx, "RC004", f"{p.get('name')}: input=untrusted"))
    return build_report(findings, scanned=len(parsers))


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
