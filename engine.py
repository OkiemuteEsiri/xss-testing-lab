"""Evidence-driven offline assessment and retest lifecycle."""
from __future__ import annotations
import argparse
import collections
import dataclasses
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable

@dataclasses.dataclass(frozen=True)
class Rule:
    code: str
    title: str
    severity: str
    impact: str
    remediation: str

ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
MAX_CASES = 1000
MAX_INPUT_BYTES = 2_000_000

def exact(value: Any, schema: dict[str, type], context: str) -> dict:
    if type(value) is not dict or set(value) != set(schema):
        raise ValueError(f"{context}: expected exactly {', '.join(sorted(schema))}")
    for key, expected in schema.items():
        if type(value[key]) is not expected:
            raise ValueError(f"{context}.{key}: expected {expected.__name__}")
    return value

def unique_pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result

def load_document(path: Path) -> dict:
    with path.open("rb") as stream:
        raw = stream.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError("input exceeds size limit")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs)

def digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()

def assess(document: dict, rules: tuple[Rule, ...], evaluate: Callable) -> dict:
    exact(document, {"schema_version": int, "scope": str, "cases": list}, "document")
    if document["schema_version"] != 1 or document["scope"] != "synthetic-local":
        raise ValueError("unsupported schema or non-lab scope")
    if not 1 <= len(document["cases"]) <= MAX_CASES:
        raise ValueError("invalid case count")
    rule_ids = {r.code for r in rules}
    if not rules or len(rules) != len(rule_ids):
        raise ValueError("invalid rule catalogue")
    seen = set()
    findings = []
    for case in document["cases"]:
        if type(case) is not dict or set(case) != {"case_id","component","baseline","retest"}:
            raise ValueError("case: expected case_id, component, baseline, retest")
        case_id, component = case["case_id"], case["component"]
        if not isinstance(case_id, str) or not ID.fullmatch(case_id) or case_id in seen:
            raise ValueError("invalid or duplicate case_id")
        if not isinstance(component, str) or not ID.fullmatch(component):
            raise ValueError("component must be a synthetic identifier")
        seen.add(case_id)
        before = evaluate(case["baseline"])
        after = None if case["retest"] is None else evaluate(case["retest"])
        if set(before) != rule_ids or (after is not None and set(after) != rule_ids):
            raise ValueError("assessment did not cover all rules")
        for rule in rules:
            initial = before[rule.code]
            current = None if after is None else after[rule.code]
            if type(initial) is not bool or (current is not None and type(current) is not bool):
                raise ValueError("invalid evaluator result")
            status = ("PASS" if initial else "OPEN") if current is None else (
                "PASS" if initial and current else
                "REMEDIATED" if not initial and current else
                "REGRESSION" if initial and not current else "OPEN")
            finding = {
                "finding_id": f"{case_id}:{rule.code}",
                "case_id": case_id, "component": component,
                "control": rule.title, "risk": rule.severity,
                "impact": rule.impact, "remediation": rule.remediation,
                "baseline": "PASS" if initial else "FAIL",
                "retest": "NOT_PROVIDED" if current is None else ("PASS" if current else "FAIL"),
                "status": status, "baseline_digest":digest(case["baseline"]),
                "retest_digest":None if after is None else digest(case["retest"]),
            }
            findings.append(finding)
    findings.sort(key=lambda f:(f["case_id"],f["finding_id"]))
    counts=collections.Counter(f["status"] for f in findings)
    active=[f for f in findings if f["status"] in {"OPEN","REGRESSION"}]
    risk_counts=collections.Counter(f["risk"] for f in active)
    return {
        "schema_version":1,"scope":"synthetic-local","input_digest":digest(document),
        "case_count":len(seen),"control_checks":len(findings),
        "status_counts":{k:counts.get(k,0) for k in ("PASS","OPEN","REMEDIATED","REGRESSION")},
        "active_risk_counts":{k:risk_counts.get(k,0) for k in ("High","Medium","Low")},
        "findings":findings,
    }

def markdown(report: dict, title: str) -> str:
    lines=[f"# {title} — Assessment Report","","**Scope:** Synthetic local evidence only.",
        f"**Cases:** {report['case_count']} | **Control checks:** {report['control_checks']}",
        f"**Evidence SHA-256:** `{report['input_digest']}`","","## Status summary","",
        "| Status | Checks |","|---|---:|"]
    lines.extend(f"| {k} | {v} |" for k,v in report["status_counts"].items())
    lines.extend(["","## Active risk","", "| Severity | Active findings |","|---|---:|"])
    lines.extend(f"| {k} | {v} |" for k,v in report["active_risk_counts"].items())
    lines.extend(["","## Finding register","","| ID | Component | Risk | Baseline | Retest | Status |","|---|---|---|---|---|---|"])
    for f in report["findings"]:
        lines.append(f"| {f['finding_id']} | {f['component']} | {f['risk']} | {f['baseline']} | {f['retest']} | {f['status']} |")
    lines.extend(["","## Remediation and retesting",""])
    for f in report["findings"]:
        if f["status"] != "PASS":
            lines.extend([f"### {f['finding_id']} — {f['control']}",f"- **Impact:** {f['impact']}",
                f"- **Remediation:** {f['remediation']}",f"- **Status:** {f['status']}",
                f"- **Baseline evidence digest:** `{f['baseline_digest']}`",
                f"- **Retest evidence digest:** `{f['retest_digest'] or 'not supplied'}`",""])
    lines.extend(["## Limitations","","This is a deterministic assessment of provided synthetic observations, not proof of vulnerability in a real system. Severity labels are qualitative. A passing retest verifies the supplied evidence only."])
    return "\n".join(lines)+"\n"

def main(rules, evaluate, title) -> int:
    parser=argparse.ArgumentParser(description=title+" (offline synthetic evidence assessment)")
    parser.add_argument("input",type=Path)
    parser.add_argument("--format",choices=("json","markdown"),default="markdown")
    parser.add_argument("--output",type=Path)
    parser.add_argument("--fail-on-open",action="store_true",help="Exit 1 when findings remain open or regress.")
    args=parser.parse_args()
    try:
        if args.output is not None and args.output.resolve()==args.input.resolve():
            raise ValueError("input and output paths must differ")
        report=assess(load_document(args.input),rules,evaluate)
        output=json.dumps(report,indent=2,sort_keys=True)+"\n" if args.format=="json" else markdown(report,title)
        if args.output:
            args.output.write_text(output,encoding="utf-8")
        else:
            print(output,end="")
        return int(args.fail_on_open and (report["status_counts"]["OPEN"]+report["status_counts"]["REGRESSION"]>0))
    except (ValueError,OSError) as exc:
        parser.exit(2,f"Assessment rejected: {exc}\n")

