import csv
import json
import hashlib
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "reports/generated"

CONFIG = ROOT / "config/system.json"
EVIDENCE = ROOT / "evidence/synthetic_evidence.json"
OBJECTIVES = ROOT / "data/processed/assessment_objectives.json"
ASSESSMENT = OUTPUT / "assessment_results.json"
RISK = OUTPUT / "risk_register.json"
RISK_POLICY = ROOT / "config/risk_policy.json"

DISCLAIMER = (
    "Synthetic portfolio demonstration. "
    "Not an official federal assessment or authorization."
)


def load_json(path):
    return json.loads(
        path.read_text(encoding="utf-8-sig")
    )


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def save_report(name, lines):
    path = OUTPUT / name
    path.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8"
    )
    print("Generated:", name)


def save_csv(name, columns, rows):
    with (OUTPUT / name).open(
        "w", newline="", encoding="utf-8-sig"
    ) as file:
        writer = csv.DictWriter(
            file, fieldnames=columns
        )
        writer.writeheader()
        writer.writerows(rows)

    print("Generated:", name)


def cell(value):
    return str(value).replace("|", r"\|").replace("\n", " ")


def table(headers, rows):
    return [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
        *[
            "| " + " | ".join(cell(v) for v in row) + " |"
            for row in rows
        ]
    ]


def validate(config, evidence, objectives, assessment, risk):
    system_id = config["system_id"]

    for item in (evidence, objectives, assessment, risk):
        require(
            item["system_id"] == system_id,
            "System ID mismatch"
        )

    for item in (evidence, assessment, risk):
        require(
            item.get("synthetic") is True,
            "Only synthetic data is permitted"
        )

    require(
        assessment["evidence_sha256"] == sha256(EVIDENCE),
        "Evidence changed; rerun assessment"
    )

    require(
        risk["assessment_sha256"] == sha256(ASSESSMENT),
        "Assessment changed; rerun risk assessment"
    )

    require(
        risk["risk_policy_sha256"] == sha256(RISK_POLICY),
        "Risk policy changed; rerun risk assessment"
    )

    require(
        assessment["policy_parameters"]
        == config["policy_parameters"],
        "System policy mismatch"
    )

    require(
        objectives["catalog_sha256"]
        == assessment["catalog_sha256"]
        == risk["catalog_sha256"],
        "Catalog hash mismatch"
    )

    require(
        evidence["assessment_date"]
        == assessment["assessment_date"]
        == risk["assessment_date"],
        "Assessment date mismatch"
    )

    results = assessment["results"]
    ids = [r["control_id"] for r in results]

    require(
        len(ids) == len(set(ids))
        and set(ids) == set(config["assessment_scope"]),
        "Assessment scope mismatch"
    )

    require(
        Counter(r["check_status"] for r in results)
        == Counter(assessment["summary"]),
        "Assessment summary mismatch"
    )

    failed = {
        r["control_id"].upper()
        for r in results
        if r["check_status"] == "FAIL"
    }

    require(
        failed == {
            r["control_id"] for r in risk["risks"]
        },
        "Risk register does not match failed checks"
    )

    print("Report input validation passed.")


def main():
    config = load_json(CONFIG)
    evidence = load_json(EVIDENCE)
    objectives = load_json(OBJECTIVES)
    assessment = load_json(ASSESSMENT)
    risk = load_json(RISK)

    validate(
        config, evidence, objectives, assessment, risk
    )

    results = assessment["results"]
    risks = risk["risks"]
    summary = risk["summary"]

    OUTPUT.mkdir(parents=True, exist_ok=True)

    def header(title):
        return [
            "# " + title,
            "",
            DISCLAIMER,
            "",
            f'System: {config["system_name"]}',
            f'System ID: {config["system_id"]}',
            f'Assessment date: {assessment["assessment_date"]}',
            f'NIST catalog version: {assessment["catalog_version"]}',
            ""
        ]

    # 1. System Security Plan
    ssp = header("System Security Plan - Draft")

    ssp += [
        "## System Description",
        "",
        "FAIS is a fictional federal administrative system.",
        "",
        "## Proposed Security Categorization",
        "",
        f'Impact level: {config["impact_level"]} (simulated)',
        "",
        "Formal FIPS 199 categorization is not established.",
        "",
        "## Proposed System Environment",
        "",
        "- Windows and Linux systems",
        "- Active Directory identity management",
        "- Role-based access control",
        "- Centralized security monitoring",
        "- Backup and vulnerability management services",
        "",
        "## Organizational Policy Parameters",
        ""
    ]

    ssp += table(
        ["Parameter", "Required value"],
        config["policy_parameters"].items()
    )

    ssp += [
        "",
        "## Security Control Implementation Observations",
        ""
    ]

    ssp += table(
        ["Control", "Title", "Evidence check", "Control status"],
        [
            (
                r["control_id"].upper(),
                r["title"],
                r["check_status"],
                r["overall_control_status"]
            )
            for r in results
        ]
    )

    ssp += [
        "",
        "## Outstanding SSP Requirements",
        "",
        "System boundary, interconnections, formal baseline, "
        "control implementation narratives and responsible "
        "officials require further documentation and review."
    ]

    save_report("SSP_Draft.md", ssp)

    # 2. Security Assessment Report
    sar = header("Security Assessment Report - Draft")

    sar += [
        "## Assessment Methodology",
        "",
        "Automated evaluation of synthetic evidence against "
        "organization-defined policy requirements.",
        "",
        "Official assessment objectives were imported from "
        "NIST OSCAL. Full examine, interview and test "
        "procedures were not performed.",
        "",
        "## Assessment Summary",
        ""
    ]

    sar += table(
        ["Status", "Count"],
        assessment["summary"].items()
    )

    sar += ["", "## Detailed Assessment Findings", ""]

    for result in results:
        sar += [
            f'### {result["control_id"].upper()} - '
            f'{result["title"]}',
            "",
            f'Evidence check: {result["check_status"]}',
            f'Overall control: {result["overall_control_status"]}',
            f'Mapping level: {result["mapping_level"]}',
            "Mapped objectives: " + (
                ", ".join(result["mapped_objective_ids"])
                or "Not yet mapped"
            ),
            "Evidence IDs: " + (
                ", ".join(result["evidence_ids"])
                or "None supplied"
            ),
            ""
        ]

        sar += [
            "- " + finding
            for finding in result["findings"]
        ]

        sar.append("")

    sar += [
        "## Assessment Conclusion",
        "",
        "Overall control satisfaction is not determined. "
        "No authorization recommendation is made."
    ]

    save_report("SAR_Draft.md", sar)

    # 3. Detailed POA&M
    poam = header("Plan of Action and Milestones - Draft")

    for item in risks:
        poam += [
            f'## {item["finding_id"]}',
            "",
            f'Control: {item["control_title"]}',
            f'Severity: {item["severity"]}',
            f'Risk score: {item["risk_score"]}/25',
            f'Risk rationale: {item["risk_rationale"]}',
            f'Owner: {item["owner"]}',
            f'Identified: {item["identified_date"]}',
            f'Target completion: {item["target_date"]}',
            f'Status: {item["status"]}',
            f'Residual risk: {item["residual_risk"]}',
            "",
            "### Findings",
            ""
        ]

        poam += ["- " + f for f in item["findings"]]

        poam += [
            "",
            "### Remediation",
            "",
            item["remediation"],
            "",
            "### Milestone",
            "",
            item["milestone"],
            "",
            "Closure requires verified remediation evidence.",
            ""
        ]

    save_report("POAM_Detailed.md", poam)

    # 4. Executive Risk Summary
    executive = header("Executive Risk Summary")

    executive += [
        "## Current Risk Posture",
        "",
        f'Controls in scope: {len(results)}',
        f'Open risks: {summary["open_risks"]}',
        f'Critical risks: {summary["critical"]}',
        f'High risks: {summary["high"]}',
        f'Moderate risks: {summary["moderate"]}',
        f'Pending reviews: {summary["pending_review"]}',
        "",
        "## Priority Remediation Actions",
        ""
    ]

    executive += table(
        ["Control", "Severity", "Action", "Owner", "Target"],
        [
            (
                r["control_id"],
                r["severity"],
                r["remediation"],
                r["owner"],
                r["target_date"]
            )
            for r in risks
        ]
    )

    executive += ["", "## Pending Assessment Reviews", ""]

    for item in risk["review_queue"]:
        executive.append(
            f'- {item["control_id"].upper()}: '
            f'{item["status"]} - {item["action"]}'
        )

    executive += [
        "",
        "## Management Recommendation",
        "",
        "Prioritize critical and high-risk deficiencies, "
        "obtain missing evidence, complete manual reviews "
        "and independently verify remediation."
    ]

    save_report("Executive_Risk_Summary.md", executive)

    # 5. Control Traceability Matrix
    traceability = []

    for result in results:
        traceability.append({
            "control_id": result["control_id"].upper(),
            "title": result["title"],
            "objective_ids": "; ".join(
                result["mapped_objective_ids"]
            ),
            "mapping_level": result["mapping_level"],
            "objective_nodes_available":
                result["objective_nodes_available"],
            "evidence_ids": "; ".join(result["evidence_ids"]),
            "check_status": result["check_status"],
            "overall_control_status":
                result["overall_control_status"],
            "findings": "; ".join(result["findings"])
        })

    save_csv(
        "Control_Traceability_Matrix.csv",
        [
            "control_id", "title", "objective_ids",
            "mapping_level", "objective_nodes_available",
            "evidence_ids", "check_status",
            "overall_control_status", "findings"
        ],
        traceability
    )

    # 6. Evidence Inventory
    inventory = []

    for control_id, records in evidence["records"].items():
        for record in records:
            inventory.append({
                "system_id": config["system_id"],
                "control_id": control_id.upper(),
                "evidence_id": record["id"],
                "source": "evidence/synthetic_evidence.json",
                "assessment_date": evidence["assessment_date"],
                "synthetic": True,
                "source_file_sha256": sha256(EVIDENCE),
                "record_sha256": hashlib.sha256(
                    json.dumps(
                        record,
                        sort_keys=True,
                        separators=(",", ":")
                    ).encode("utf-8")
                ).hexdigest()
            })

    save_csv(
        "Evidence_Inventory.csv",
        [
            "system_id", "control_id", "evidence_id",
            "source", "assessment_date", "synthetic",
            "source_file_sha256", "record_sha256"
        ],
        inventory
    )

    print("\n=== REPORT GENERATION SUMMARY ===")
    print("Reports generated: 6")
    print("Controls documented:", len(results))
    print("Open risks documented:", len(risks))
    print("Evidence records documented:", len(inventory))
    print("Pending reviews:", len(risk["review_queue"]))
    print("Output directory:", OUTPUT)
    print("Report generation completed successfully.")


if __name__ == "__main__":
    main()
