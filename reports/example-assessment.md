# Cross-Site Scripting (XSS) Assessment Lab — Assessment Report

**Scope:** Synthetic local evidence only.
**Cases:** 4 | **Control checks:** 12
**Evidence SHA-256:** `75d26e6821a4f824a66ad6b1395baf5cfdb5c9a4111d0fd45f77ae65d65cb8fa`

## Status summary

| Status | Checks |
|---|---:|
| PASS | 5 |
| OPEN | 3 |
| REMEDIATED | 3 |
| REGRESSION | 1 |

## Active risk

| Severity | Active findings |
|---|---:|
| High | 3 |
| Medium | 1 |
| Low | 0 |

## Finding register

| ID | Component | Risk | Baseline | Retest | Status |
|---|---|---|---|---|---|
| CASE-001:XSS-01 | profile-link | High | FAIL | PASS | REMEDIATED |
| CASE-001:XSS-02 | profile-link | High | FAIL | PASS | REMEDIATED |
| CASE-001:XSS-03 | profile-link | Medium | PASS | PASS | PASS |
| CASE-002:XSS-01 | message-preview | High | FAIL | PASS | REMEDIATED |
| CASE-002:XSS-02 | message-preview | High | FAIL | FAIL | OPEN |
| CASE-002:XSS-03 | message-preview | Medium | PASS | PASS | PASS |
| CASE-003:XSS-01 | search-result | High | PASS | PASS | PASS |
| CASE-003:XSS-02 | search-result | High | PASS | PASS | PASS |
| CASE-003:XSS-03 | search-result | Medium | PASS | FAIL | REGRESSION |
| CASE-004:XSS-01 | profile-link | High | FAIL | NOT_PROVIDED | OPEN |
| CASE-004:XSS-02 | profile-link | High | FAIL | NOT_PROVIDED | OPEN |
| CASE-004:XSS-03 | profile-link | Medium | PASS | NOT_PROVIDED | PASS |

## Remediation and retesting

### CASE-001:XSS-01 — Contextual output protection
- **Impact:** Unsafe rendering of untrusted data may compromise browser-side trust.
- **Remediation:** Use context-appropriate output handling; sanitize approved rich HTML and validate URL destinations.
- **Status:** REMEDIATED
- **Baseline evidence digest:** `2fdbde2cea82ba892da064f95314a46261fcbdd4879322e35271d549bab39553`
- **Retest evidence digest:** `c689d36b4634aea36ea92d2630e9a8f02101f29647dba7d7966ac2ec0afbc127`

### CASE-001:XSS-02 — DOM insertion control
- **Impact:** Unsafe DOM insertion increases the chance that untrusted content is interpreted as markup or code.
- **Remediation:** Use safe DOM text and attribute operations and tightly reviewed rendering paths.
- **Status:** REMEDIATED
- **Baseline evidence digest:** `2fdbde2cea82ba892da064f95314a46261fcbdd4879322e35271d549bab39553`
- **Retest evidence digest:** `c689d36b4634aea36ea92d2630e9a8f02101f29647dba7d7966ac2ec0afbc127`

### CASE-002:XSS-01 — Contextual output protection
- **Impact:** Unsafe rendering of untrusted data may compromise browser-side trust.
- **Remediation:** Use context-appropriate output handling; sanitize approved rich HTML and validate URL destinations.
- **Status:** REMEDIATED
- **Baseline evidence digest:** `2fdbde2cea82ba892da064f95314a46261fcbdd4879322e35271d549bab39553`
- **Retest evidence digest:** `03fa63008c7c9ace2c4358e6d16006f55948799d2ef096b3dbedc6ea8b736030`

### CASE-002:XSS-02 — DOM insertion control
- **Impact:** Unsafe DOM insertion increases the chance that untrusted content is interpreted as markup or code.
- **Remediation:** Use safe DOM text and attribute operations and tightly reviewed rendering paths.
- **Status:** OPEN
- **Baseline evidence digest:** `2fdbde2cea82ba892da064f95314a46261fcbdd4879322e35271d549bab39553`
- **Retest evidence digest:** `03fa63008c7c9ace2c4358e6d16006f55948799d2ef096b3dbedc6ea8b736030`

### CASE-003:XSS-03 — Content Security Policy
- **Impact:** Missing defense-in-depth can increase consequences if rendering controls fail.
- **Remediation:** Adopt a restrictive, tested Content Security Policy appropriate to the application.
- **Status:** REGRESSION
- **Baseline evidence digest:** `c689d36b4634aea36ea92d2630e9a8f02101f29647dba7d7966ac2ec0afbc127`
- **Retest evidence digest:** `9e18940a9246ffb3c93102a7f18e170f02c0c9d8130ab644e696464e7142702a`

### CASE-004:XSS-01 — Contextual output protection
- **Impact:** Unsafe rendering of untrusted data may compromise browser-side trust.
- **Remediation:** Use context-appropriate output handling; sanitize approved rich HTML and validate URL destinations.
- **Status:** OPEN
- **Baseline evidence digest:** `2fdbde2cea82ba892da064f95314a46261fcbdd4879322e35271d549bab39553`
- **Retest evidence digest:** `not supplied`

### CASE-004:XSS-02 — DOM insertion control
- **Impact:** Unsafe DOM insertion increases the chance that untrusted content is interpreted as markup or code.
- **Remediation:** Use safe DOM text and attribute operations and tightly reviewed rendering paths.
- **Status:** OPEN
- **Baseline evidence digest:** `2fdbde2cea82ba892da064f95314a46261fcbdd4879322e35271d549bab39553`
- **Retest evidence digest:** `not supplied`

## Limitations

This is a deterministic assessment of provided synthetic observations, not proof of vulnerability in a real system. Severity labels are qualitative. A passing retest verifies the supplied evidence only.
