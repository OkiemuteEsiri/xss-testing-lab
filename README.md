# Cross-Site Scripting (XSS) Assessment Lab

Reviews controlled rendering observations across text, attributes, rich HTML and URL contexts. Distinguishes contextual encoding, sanitization and browser protections without executing scripts.

## Security engineering objective

Demonstrate the full penetration-testing assessment lifecycle: assess bounded, authorized evidence; classify control failures; quantify open qualitative risk; communicate remediation; and require independent retest observations before closure. This is a safe offline portfolio lab, not a scanner or exploitation framework. It never uses network sockets, credentials, production systems, or offensive payloads.

## Architecture

```text
Synthetic evidence (JSON) -> strict schema validation -> domain-specific control checks
 -> baseline + retest comparison -> finding register and active risk -> Markdown/JSON report
```

- **assessment.py** — Context-aware rendering and browser security controls; explicit control rules and contextual evaluation.
- **engine.py** — fail-closed data validation, stable finding IDs, evidence digests, risk summaries and retest status.
- **examples/evidence.json** — four controlled scenarios covering remediation, unresolved risk, regression and missing retest.
- **reports/example-assessment.md** — reproducible example technical report.
- **tests/test_lab.py** — unit tests for domain-specific policy decisions and assessment integrity.

## Control catalogue

| ID | Control | Qualitative severity |
|---|---|---|
| XSS-01 | Contextual output protection | High |
| XSS-02 | DOM insertion control | High |
| XSS-03 | Content Security Policy | Medium |

Severity is a qualitative lab classification, not a calculated CVSS score. Risk remains open until the supplied retest satisfies the control. A regression occurs when a previously passing control fails on retest.

## Run locally

Requires Python 3.10+; no third-party dependencies.

```bash
python -m unittest discover -s tests -v
python assessment.py examples/evidence.json --format markdown
python assessment.py examples/evidence.json --format json --output assessment.json
```

Use `--fail-on-open` to return exit 1 if open findings or regressions remain; invalid input exits 2. Reviewed evidence is deliberately local-only. Reports include SHA-256 digests of canonical evidence to support reproducibility, not cryptographic proof of provenance.

## Assessment methodology

1. Confirm the scope is synthetic-local and the case identifiers are unique.
2. Review baseline observations against the domain control catalogue.
3. Prioritize active findings using qualitative impact and document remediation.
4. Evaluate independent post-change observations; keep missing or failed retests open.
5. Review the finding register, active-risk metrics, and evidence digests.

## Limitations

This lab evaluates provided observations. It does not discover vulnerabilities, execute attack techniques, validate the truth of evidence, or represent a real client engagement. Real penetration testing requires explicit authorization, defined scope, competent manual assessment, and appropriate handling of sensitive evidence. No customer data is included.
