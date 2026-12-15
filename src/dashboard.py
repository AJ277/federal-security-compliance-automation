import html
import sqlite3
from pathlib import Path

from src.reporting import (
    load_json, validate, CONFIG, EVIDENCE,
    OBJECTIVES, ASSESSMENT, RISK
)

ROOT = Path(__file__).resolve().parents[1]
DATABASE = ROOT / "database/nist_controls.sqlite"
OUTPUT = ROOT / "reports/generated/dashboard.html"


def esc(value):
    return html.escape(str(value), quote=True)


def status_class(status):
    return {
        "PASS": "green",
        "FAIL": "red",
        "CRITICAL": "red",
        "HIGH": "orange",
        "MODERATE": "yellow",
        "LOW": "green",
        "INSUFFICIENT_EVIDENCE": "yellow",
        "MANUAL_REVIEW": "blue"
    }.get(status, "muted")


def metric(label, value, color="blue"):
    return f"""
    <div class="metric">
        <div class="label">{esc(label)}</div>
        <div class="value {color}">{esc(value)}</div>
    </div>
    """


def badge(status):
    return (
        f'<span class="badge {status_class(status)}">'
        f'{esc(status.replace("_", " "))}</span>'
    )


def bar(label, count, total, color):
    width = count / total * 100 if total else 0

    return f"""
    <div class="bar-label">
        <span>{esc(label)}</span><strong>{count}</strong>
    </div>
    <div class="track">
        <div class="bar {color}-bg"
             style="width:{width:.2f}%"></div>
    </div>
    """


def main():
    config = load_json(CONFIG)
    evidence = load_json(EVIDENCE)
    objectives = load_json(OBJECTIVES)
    assessment = load_json(ASSESSMENT)
    risk = load_json(RISK)

    validate(config, evidence, objectives, assessment, risk)

    conn = sqlite3.connect(
        DATABASE.as_uri() + "?mode=ro", uri=True
    )

    try:
        catalog_count = conn.execute(
            "SELECT COUNT(*) FROM security_controls"
        ).fetchone()[0]

        family_count = conn.execute(
            "SELECT COUNT(DISTINCT family) "
            "FROM security_controls"
        ).fetchone()[0]

        metadata = dict(conn.execute(
            "SELECT key, value FROM catalog_metadata"
        ))

        if metadata["sha256"] != assessment["catalog_sha256"]:
            raise ValueError("Database catalog hash mismatch")

    finally:
        conn.close()

    results = assessment["results"]
    risks = risk["risks"]
    counts = assessment["summary"]
    summary = risk["summary"]

    objective_count = sum(
        len(c["objectives"])
        for c in objectives["controls"]
    )

    evidence_count = sum(
        len(records)
        for records in evidence["records"].values()
    )

    metrics = "".join([
        metric("NIST Catalog Controls", f"{catalog_count:,}"),
        metric("Control Families", family_count),
        metric("Assessment Objective Nodes", objective_count),
        metric("Controls in Scope", len(results)),
        metric("Passed Checks", counts.get("PASS", 0), "green"),
        metric("Failed Checks", counts.get("FAIL", 0), "red"),
        metric("Critical Risks", summary["critical"], "red"),
        metric("High Risks", summary["high"], "orange"),
        metric("Pending Reviews", summary["pending_review"], "yellow"),
        metric("Evidence Records", evidence_count),
        metric("Open POA&M Items", summary["open_risks"], "orange"),
        metric("Catalog Version", assessment["catalog_version"])
    ])

    assessment_bars = "".join(
        bar(label, counts.get(status, 0), len(results), color)
        for label, status, color in [
            ("Passed", "PASS", "green"),
            ("Failed", "FAIL", "red"),
            ("Insufficient Evidence", "INSUFFICIENT_EVIDENCE", "yellow"),
            ("Manual Review", "MANUAL_REVIEW", "blue"),
            ("Not Assessed", "NOT_ASSESSED", "muted")
        ]
    )

    risk_bars = "".join(
        bar(label.title(), summary[label], len(risks), color)
        for label, color in [
            ("critical", "red"),
            ("high", "orange"),
            ("moderate", "yellow"),
            ("low", "green")
        ]
    )

    control_rows = []

    for result in results:
        findings = "<br>".join(
            esc(f) for f in result["findings"]
        )

        evidence_ids = ", ".join(
            result["evidence_ids"]
        ) or "None"

        mapped = ", ".join(
            result["mapped_objective_ids"]
        ) or "Control-level only"

        control_rows.append(f"""
        <tr data-status="{esc(result['check_status'])}">
            <td>{esc(result['control_id'].upper())}</td>
            <td>{esc(result['title'])}</td>
            <td>{badge(result['check_status'])}</td>
            <td>{esc(evidence_ids)}</td>
            <td>{esc(mapped)}</td>
            <td>{findings}</td>
        </tr>
        """)

    risk_rows = []

    for item in risks:
        risk_rows.append(f"""
        <tr>
            <td>{esc(item['control_id'])}</td>
            <td>{badge(item['severity'])}</td>
            <td>{item['risk_score']}/25</td>
            <td>{esc(item['owner'])}</td>
            <td>{esc(item['remediation'])}</td>
            <td>{esc(item['target_date'])}</td>
            <td>{esc(item['status'])}</td>
        </tr>
        """)

    review_rows = []

    for item in risk["review_queue"]:
        review_rows.append(f"""
        <tr>
            <td>{esc(item['control_id'].upper())}</td>
            <td>{esc(item['title'])}</td>
            <td>{badge(item['status'])}</td>
            <td>{esc(item['action'])}</td>
        </tr>
        """)

    report_files = [
        ("System Security Plan", "SSP_Draft.md"),
        ("Security Assessment Report", "SAR_Draft.md"),
        ("Detailed POA&M", "POAM_Detailed.md"),
        ("POA&M Spreadsheet", "poam_draft.csv"),
        ("Executive Risk Summary", "Executive_Risk_Summary.md"),
        ("Control Traceability Matrix", "Control_Traceability_Matrix.csv"),
        ("Evidence Inventory", "Evidence_Inventory.csv"),
        ("Assessment Results", "assessment_results.json"),
        ("Risk Register", "risk_register.json")
    ]

    report_links = []

    for label, filename in report_files:
        if not (OUTPUT.parent / filename).is_file():
            raise FileNotFoundError(filename)

        report_links.append(
            f'<a class="report-link" href="{esc(filename)}">'
            f'{esc(label)}</a>'
        )

    template = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FAIS Security Compliance Dashboard</title>
<style>
* { box-sizing: border-box; }
body {
    margin: 0;
    background: #0b1120;
    color: #e2e8f0;
    font: 14px Arial, sans-serif;
    line-height: 1.6;
}
header {
    padding: 30px 5%;
    background: #111c30;
    border-bottom: 1px solid #334155;
}
header h1 { margin: 0; font-size: 28px; }
header p { color: #94a3b8; margin: 4px 0; }
main { max-width: 1600px; margin: auto; padding: 26px; }
.notice {
    background: #292519;
    color: #fde68a;
    border: 1px solid #854d0e;
    border-radius: 8px;
    padding: 14px;
    margin-bottom: 24px;
}
.metrics {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 16px;
}
.metric, .panel {
    background: #172338;
    border: 1px solid #334155;
    border-radius: 10px;
    padding: 20px;
}
.metric .label { color: #a8b5c9; }
.metric .value { font-size: 32px; font-weight: bold; }
.green { color: #4ade80; }
.red { color: #f87171; }
.orange { color: #fb923c; }
.yellow { color: #facc15; }
.blue { color: #60a5fa; }
.muted { color: #94a3b8; }
.green-bg { background: #22c55e; }
.red-bg { background: #ef4444; }
.orange-bg { background: #f97316; }
.yellow-bg { background: #eab308; }
.blue-bg { background: #3b82f6; }
.muted-bg { background: #64748b; }
.charts {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: 20px;
    margin: 24px 0;
}
.bar-label {
    display: flex;
    justify-content: space-between;
    margin: 12px 0 4px;
}
.track {
    background: #334155;
    border-radius: 5px;
    overflow: hidden;
    height: 14px;
}
.bar { height: 14px; border-radius: 5px; }
section { margin: 24px 0; }
h2 { margin-top: 0; font-size: 20px; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th, td {
    text-align: left;
    padding: 13px;
    border-bottom: 1px solid #334155;
    vertical-align: top;
}
th { color: #93c5fd; background: #111c30; }
tr:hover { background: #21304a; }
.badge {
    font-size: 11px;
    font-weight: bold;
    white-space: nowrap;
}
.filters {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    margin-bottom: 18px;
}
input, select {
    background: #0f172a;
    color: #e2e8f0;
    border: 1px solid #475569;
    border-radius: 6px;
    padding: 10px;
}
input { flex: 1; min-width: 220px; }
.report-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
    gap: 12px;
}
.report-link {
    color: #93c5fd;
    background: #111c30;
    border: 1px solid #334155;
    padding: 14px;
    border-radius: 6px;
    text-decoration: none;
}
.report-link:hover { background: #263754; }
footer {
    padding: 24px;
    text-align: center;
    color: #94a3b8;
    overflow-wrap: anywhere;
}
</style>
</head>
<body>
<header>
    <h1>Federal Security Compliance Dashboard</h1>
    <p>Federal Administrative Information System | FAIS-001</p>
    <p>NIST SP 800-53 / 800-53A | Assessment: @@DATE@@</p>
</header>
<main>
<div class="notice">
    Synthetic portfolio demonstration.
    Overall control satisfaction: NOT DETERMINED.
    No federal authorization or compliance determination is implied.
</div>

<div class="metrics">@@METRICS@@</div>

<div class="charts">
    <div class="panel">
        <h2>Assessment Results</h2>
        @@ASSESSMENT_BARS@@
    </div>
    <div class="panel">
        <h2>Risk Severity Distribution</h2>
        @@RISK_BARS@@
    </div>
</div>

<section class="panel">
    <h2>Security Control Assessment</h2>
    <div class="filters">
        <input id="search" aria-label="Search controls"
               placeholder="Search controls, evidence or findings...">
        <select id="status" aria-label="Filter by status">
            <option value="">All statuses</option>
            <option value="PASS">Pass</option>
            <option value="FAIL">Fail</option>
            <option value="INSUFFICIENT_EVIDENCE">
                Insufficient Evidence
            </option>
            <option value="MANUAL_REVIEW">Manual Review</option>
            <option value="NOT_ASSESSED">Not Assessed</option>
        </select>
    </div>
    <p id="result-count"></p>
    <div class="table-wrap">
    <table>
        <thead>
            <tr>
                <th>Control</th><th>Title</th><th>Check Status</th>
                <th>Evidence IDs</th><th>Mapped Objectives</th>
                <th>Findings</th>
            </tr>
        </thead>
        <tbody id="controls">@@CONTROL_ROWS@@</tbody>
    </table>
    </div>
</section>

<section class="panel">
    <h2>Plan of Action and Milestones</h2>
    <div class="table-wrap">
    <table>
        <thead>
            <tr>
                <th>Control</th><th>Severity</th><th>Score</th>
                <th>Owner</th><th>Remediation</th>
                <th>Target Date</th><th>Status</th>
            </tr>
        </thead>
        <tbody>@@RISK_ROWS@@</tbody>
    </table>
    </div>
</section>

<section class="panel">
    <h2>Pending Assessment Reviews</h2>
    <div class="table-wrap">
    <table>
        <thead>
            <tr>
                <th>Control</th><th>Title</th>
                <th>Status</th><th>Required Action</th>
            </tr>
        </thead>
        <tbody>@@REVIEW_ROWS@@</tbody>
    </table>
    </div>
</section>

<section class="panel">
    <h2>Security Documentation and Reports</h2>
    <div class="report-grid">@@REPORT_LINKS@@</div>
</section>

<footer>
    Federal Security Compliance Automation Platform<br>
    Portfolio Project | Andrew Klein<br>
    Catalog SHA-256: @@HASH@@
</footer>
</main>

<script>
const search = document.getElementById("search");
const status = document.getElementById("status");
const rows = document.querySelectorAll("#controls tr");

function filterControls() {
    const term = search.value.toLowerCase().trim();
    let visible = 0;

    rows.forEach(row => {
        const matchesText =
            row.textContent.toLowerCase().includes(term);

        const matchesStatus =
            !status.value || row.dataset.status === status.value;

        const show = matchesText && matchesStatus;
        row.hidden = !show;

        if (show) visible++;
    });

    document.getElementById("result-count").textContent =
        "Showing " + visible + " of " + rows.length + " controls";
}

search.addEventListener("input", filterControls);
status.addEventListener("change", filterControls);
filterControls();
</script>
</body>
</html>
"""

    replacements = {
        "@@DATE@@": esc(assessment["assessment_date"]),
        "@@METRICS@@": metrics,
        "@@ASSESSMENT_BARS@@": assessment_bars,
        "@@RISK_BARS@@": risk_bars,
        "@@CONTROL_ROWS@@": "".join(control_rows),
        "@@RISK_ROWS@@": "".join(risk_rows),
        "@@REVIEW_ROWS@@": "".join(review_rows),
        "@@REPORT_LINKS@@": "".join(report_links),
        "@@HASH@@": esc(assessment["catalog_sha256"])
    }

    for placeholder, value in replacements.items():
        template = template.replace(placeholder, value)

    OUTPUT.write_text(template, encoding="utf-8")

    print("\n=== DASHBOARD GENERATION ===")
    print("Catalog controls:", catalog_count)
    print("Control families:", family_count)
    print("Assessment objective nodes:", objective_count)
    print("Controls displayed:", len(results))
    print("Open risks displayed:", len(risks))
    print("Pending reviews:", len(review_rows))
    print("Evidence records:", evidence_count)
    print("Report links:", len(report_links))
    print("Dashboard:", OUTPUT)
    print("Dashboard generated successfully.")


if __name__ == "__main__":
    main()
