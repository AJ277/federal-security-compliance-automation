# Federal Security Compliance Automation Platform

[![DevSecOps Pipeline](https://github.com/AJ277/federal-security-compliance-automation/actions/workflows/devsecops.yml/badge.svg?branch=main)](https://github.com/AJ277/federal-security-compliance-automation/actions/workflows/devsecops.yml)

An automated cybersecurity governance, risk, and compliance
(GRC) platform demonstrating federal security control
assessment, risk management, evidence validation, and
continuous integration using official NIST OSCAL data.

Developed by Andrew Klein.

## Project Overview

The platform imports the official NIST SP 800-53 and
SP 800-53A Revision 5.2.0 catalog and evaluates synthetic
security evidence for a fictional federal information system.

The application generates security assessment findings,
risk registers, remediation plans, draft authorization
documentation, and an interactive compliance dashboard.

## Verified Project Results

| Metric | Result |
|---|---:|
| NIST controls and enhancements | 1,196 |
| Base controls | 324 |
| Control enhancements | 872 |
| Control families | 20 |
| Controls in assessment scope | 12 |
| Assessment objective nodes | 128 |
| Assessment method entries | 35 |
| Synthetic evidence records | 13 |
| Passed evidence checks | 5 |
| Failed evidence checks | 5 |
| Pending assessment reviews | 2 |
| Critical risks | 2 |
| High risks | 2 |
| Moderate risks | 1 |
| Open POA&M findings | 5 |
| Generated reports and dashboard | 10 |
| Automated tests passed locally | 48/48 |

## Technologies

- Python 3.13
- SQLite and SQL
- NIST OSCAL
- JSON and CSV
- HTML, CSS, and JavaScript
- Git and GitHub
- GitHub Actions
- Bandit SAST
- Gitleaks secret scanning
- Dependabot
- SHA-256 integrity verification
- Python unittest

## System Architecture

```mermaid
flowchart TD
    A[Official NIST OSCAL Catalog] --> B[SHA-256 Verification]
    B --> C[OSCAL Ingestion]
    C --> D[SQLite Control Database]
    D --> E[Assessment Objective Extraction]
    E --> F[Security Assessment Engine]
    G[Synthetic Security Evidence] --> F
    H[Organizational Security Policy] --> F
    F --> I[Risk Assessment Engine]
    I --> J[POAM and Risk Register]
    F --> K[Security Reporting Engine]
    I --> K
    K --> L[SSP and SAR Drafts]
    K --> M[Evidence and Traceability Reports]
    K --> N[Interactive Dashboard]
```

## Security Assessment Scope

| Control | Description |
|---|---|
| AC-2 | Account Management |
| AC-3 | Access Enforcement |
| AC-6 | Least Privilege |
| AU-2 | Event Logging |
| AU-6 | Audit Record Review |
| CM-2 | Baseline Configuration |
| IA-2 | Identification and Authentication |
| IR-4 | Incident Handling |
| RA-5 | Vulnerability Monitoring and Scanning |
| SI-2 | Flaw Remediation |
| SI-4 | System Monitoring |
| CP-9 | System Backup |

## Risk Management

The platform uses a demonstration likelihood-impact
risk model to classify confirmed evidence deficiencies.

| Severity | Score | Remediation Target |
|---|---|---|
| Critical | 20-25 | 7 days |
| High | 12-19 | 30 days |
| Moderate | 6-11 | 60 days |
| Low | 1-5 | 90 days |

Missing evidence and manual assessment requirements
are tracked separately rather than assigned
unsupported risk scores.

## Generated Documentation

- System Security Plan (SSP) draft
- Security Assessment Report (SAR) draft
- Detailed Plan of Action and Milestones (POA&M)
- Executive Risk Summary
- Control Traceability Matrix
- Evidence Inventory
- Assessment Results
- Risk Register
- POA&M CSV
- Interactive HTML Dashboard

## Getting Started

Python 3.13 and Git are recommended.
No third-party runtime Python packages are required.

Clone the repository and navigate to the project directory.

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe scripts\run_pipeline.py
Start-Process ".\reports\generated\dashboard.html"
```

### Linux or macOS

```bash
python3 -m venv .venv
.venv/bin/python scripts/run_pipeline.py
```

Open `reports/generated/dashboard.html` in a browser.

Internet access is required for the initial NIST
catalog download. Subsequent local builds can reuse
the verified catalog.

## Searching Security Controls

```powershell
.\.venv\Scripts\python.exe -m src.search --id AC-2
.\.venv\Scripts\python.exe -m src.search --family IR
.\.venv\Scripts\python.exe -m src.search --search authentication
.\.venv\Scripts\python.exe -m src.assessment_viewer RA-5
```

## Automated Testing

The test suite includes:

- 26 security assessment unit tests
- 12 risk management unit tests
- 10 integration tests

All 48 tests passed during local validation.

## DevSecOps Pipeline

The GitHub Actions workflow is configured to perform:

1. Secure repository checkout
2. Gitleaks secret detection
3. Bandit static application security testing
4. NIST catalog integrity verification
5. Automated application build
6. Unit and integration testing
7. Security report and artifact publication

Hosted workflow verification is pending the initial push.

## Security Design

- Parameterized SQL queries
- Read-only database access for queries
- Evidence integrity verification
- Catalog SHA-256 verification
- Strict evidence type validation
- HTML output escaping
- Least-privilege CI permissions
- Synthetic data processing
- Security scanning gates
- Separation of source and generated artifacts

## Project Limitations

This is an independent educational portfolio project.

The Federal Administrative Information System (FAIS)
and all organizational evidence are fictional.

The 12 selected controls are not a complete federal
security baseline. Automated evidence checks do not
establish overall security control satisfaction.

Assessment objective mappings are partial.
MFA-specific enhancements require additional assessment.
Risk scores and remediation deadlines are demonstration
policy assumptions.

The generated SSP, SAR, and POA&M are demonstration
drafts, not official authorization documents or
schema-valid OSCAL authorization artifacts.

No federal authorization, certification, agency
endorsement, or compliance determination is implied.

## Official References

- NIST SP 800-53:
  https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final
- NIST SP 800-53A:
  https://csrc.nist.gov/pubs/sp/800/53/a/r5/final
- NIST Risk Management Framework:
  https://csrc.nist.gov/projects/risk-management
- NIST OSCAL:
  https://pages.nist.gov/OSCAL/
- Official NIST OSCAL content:
  https://github.com/usnistgov/oscal-content
- Catalog source release: oscal-content v1.5.0

## Author

Andrew Klein

Professional interests include cybersecurity,
federal security compliance, security operations,
risk management, and DevSecOps.

## Dashboard Screenshots

### Executive Dashboard

![Dashboard Overview](docs/screenshots/dashboard-overview.png)

### Security Control Assessment

![Control Assessment](docs/screenshots/control-assessment.png)

### Risk Register and POA&M

![Risk Register](docs/screenshots/poam-risk-register.png)

### Security Documentation

![Security Documentation](docs/screenshots/security-documentation.png)

## Security Analysis Results

| Security metric | Result |
|---|---:|
| High-severity SAST findings | 0 |
| Medium-severity SAST findings | 0 |
| Low-severity SAST findings | 3 reviewed |
| Scan errors | 0 |
| Gitleaks detected secrets in reviewed scan | 0 |
| Blocking security gate | Passed |

All three low-severity findings were reviewed.
Two represent acceptable subprocess usage under the
current design, and one is a false positive.

See the [Security Scan Review](docs/SECURITY_SCAN_REVIEW.md)
for detailed findings and dispositions.
