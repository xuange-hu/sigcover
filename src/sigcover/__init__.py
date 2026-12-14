"""sigcover - release artifact signature coverage auditor.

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
    Rule("SC001", 'unsigned executable asset', "critical", 'an executable release asset has no signature'),
    Rule("SC002", 'signature without provenance', "high", 'asset is signed but has no provenance attestation'),
    Rule("SC003", 'coverage below declared threshold', "medium", 'signature coverage is lower than the release policy requires'),
    Rule("SC004", 'orphan signature record', "medium", 'a signature references an asset that does not exist'),
)
RULE_BY_ID = {r.id: r for r in RULES}


EXECUTABLE_EXT = (".exe", ".whl", ".tar.gz", ".dmg", ".msi", ".deb", ".rpm", ".apk")


def audit_text(text: str, source: str = "release.json") -> Report:
    findings = []
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        report = build_report([])
        report.errors.append("input is not valid JSON")
        return report
    assets = data.get("assets", [])
    signatures = data.get("signatures", [])
    if not isinstance(assets, list) or not isinstance(signatures, list):
        report = build_report([])
        report.errors.append("assets and signatures must be JSON arrays")
        return report
    signed_names = set()
    for entry in signatures:
        if isinstance(entry, dict):
            signed_names.add(str(entry.get("asset", "")))
        else:
            signed_names.add(str(entry))
    asset_names = set()
    signed_count = 0
    scanned = 0
    for idx, asset in enumerate(assets, 1):
        if not isinstance(asset, dict):
            continue
        scanned += 1
        name = str(asset.get("name", ""))
        asset_names.add(name)
        is_signed = bool(asset.get("signed")) or name in signed_names
        if is_signed:
            signed_count += 1
        elif name.lower().endswith(EXECUTABLE_EXT):
            findings.append(make(RULE_BY_ID, source, idx, "SC001",
                                 f"asset={name} signed=false"))
        if is_signed and not asset.get("provenance"):
            findings.append(make(RULE_BY_ID, source, idx, "SC002",
                                 f"asset={name} provenance=false"))
    try:
        threshold = float(data.get("threshold", 1.0))
    except (ValueError, TypeError):
        threshold = 1.0
    if scanned:
        coverage = signed_count / scanned
        if coverage < threshold:
            findings.append(make(RULE_BY_ID, source, 1, "SC003",
                                 f"coverage={coverage:.2f} threshold={threshold:.2f}"))
    for idx, name in enumerate(sorted(signed_names - asset_names), 1):
        findings.append(make(RULE_BY_ID, source, idx, "SC004", f"signature asset={name}"))
    return build_report(findings, scanned=scanned)


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
