# Static Application Security Testing Review

## Assessment Information

- Review date: December 15, 2026
- Reviewer: Andrew Klein
- Security scanner: Bandit 1.9.4
- Python lines analyzed: 1838
- High-severity findings: 0
- Medium-severity findings: 0
- Low-severity findings: 3
- Scan errors: 0
- Blocking security gate: PASS

## Finding B404 - Subprocess Import

File: scripts/run_pipeline.py
Severity: Low
Confidence: High

The subprocess module executes predetermined application
pipeline stages and automated tests.

Disposition: Reviewed - acceptable use.

## Finding B603 - Subprocess Execution

File: scripts/run_pipeline.py
Severity: Low
Confidence: High

The application executes predetermined Python commands
using an argument list without shell execution.
External user-supplied commands are not supported.

Disposition: Reviewed - acceptable under current design.

## Finding B105 - Possible Hardcoded Password

File: src/dashboard.py
Severity: Low
Confidence: Medium

The identified string represents a CSS color assigned
to an assessment status, not a password or secret.

Disposition: False positive.

## Security Gate Policy

The CI/CD pipeline generates two Bandit reports:

- bandit-full.json: Comprehensive security findings.
- bandit.json: Findings meeting blocking thresholds.

Medium-or-higher severity findings with medium-or-higher
confidence block successful pipeline execution.

No security rules were disabled to eliminate findings.

## Conclusion

All three findings were reviewed. No confirmed exploitable
vulnerability was identified among these findings.

Static analysis alone does not establish that an
application is free from vulnerabilities.
