import csv
import json
import hashlib
from datetime import date, timedelta
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]

ASSESSMENT = ROOT / "reports/generated/assessment_results.json"
POLICY = ROOT / "config/risk_policy.json"
CONFIG = ROOT / "config/system.json"
EVIDENCE = ROOT / "evidence/synthetic_evidence.json"

OUTPUT = ROOT / "reports/generated/risk_register.json"
POAM = ROOT / "reports/generated/poam_draft.csv"


def load_json(path):
    return json.loads(
        path.read_text(encoding="utf-8-sig")
    )


def calculate_risk(likelihood, impact):
    for value in (likelihood, impact):
        if type(value) is not int or not 1 <= value <= 5:
            raise ValueError("Risk values must be integers from 1 to 5")

    score = likelihood * impact

    if score >= 20:
        return score, "CRITICAL", 7
    elif score >= 12:
        return score, "HIGH", 30
    elif score >= 6:
        return score, "MODERATE", 60
    else:
        return score, "LOW", 90


def main():
    report = load_json(ASSESSMENT)
    policy = load_json(POLICY)
    config = load_json(CONFIG)

    if report.get("synthetic") is not True:
        raise ValueError("Only synthetic assessments are permitted")

    if report["system_id"] != config["system_id"]:
        raise ValueError("System ID mismatch")

    evidence_hash = hashlib.sha256(
        EVIDENCE.read_bytes()
    ).hexdigest()

    if report["evidence_sha256"] != evidence_hash:
        raise ValueError(
            "Evidence has changed. Rerun assessment engine."
        )

    if report["policy_parameters"] != config["policy_parameters"]:
        raise ValueError(
            "Policy has changed. Rerun assessment engine."
        )

    actual_counts = Counter(
        r["check_status"] for r in report["results"]
    )

    if actual_counts != Counter(report["summary"]):
        raise ValueError("Assessment summary mismatch")

    ids = [r["control_id"] for r in report["results"]]

    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate assessment control IDs")

    if set(ids) != set(config["assessment_scope"]):
        raise ValueError("Assessment scope mismatch")

    assessment_date = date.fromisoformat(
        report["assessment_date"]
    )

    risks = []
    review_queue = []

    for result in report["results"]:
        control_id = result["control_id"]
        status = result["check_status"]

        if status == "PASS":
            continue

        if status != "FAIL":
            review_queue.append({
                "control_id": control_id,
                "title": result["title"],
                "status": status,
                "findings": result["findings"],
                "risk_score": None,
                "action": "Collect evidence or conduct manual assessment"
            })
            continue

        if control_id not in policy:
            raise ValueError(
                f"Risk policy missing for {control_id}"
            )

        profile = policy[control_id]

        score, severity, days = calculate_risk(
            profile["likelihood"],
            profile["impact"]
        )

        deadline = assessment_date + timedelta(days=days)

        risks.append({
            "finding_id": (
                f'{report["system_id"]}-{control_id.upper()}'
            ),
            "control_id": control_id.upper(),
            "control_title": result["title"],
            "findings": result["findings"],
            "evidence_ids": result["evidence_ids"],
            "objective_ids": result["mapped_objective_ids"],
            "likelihood": profile["likelihood"],
            "impact": profile["impact"],
            "risk_score": score,
            "severity": severity,
            "risk_rationale": profile["rationale"],
            "owner": profile["owner"],
            "remediation": profile["remediation"],
            "milestone": profile["milestone"],
            "identified_date": assessment_date.isoformat(),
            "target_date": deadline.isoformat(),
            "status": "OPEN",
            "residual_risk": "NOT_ASSESSED"
        })

    risks.sort(
        key=lambda item: (
            -item["risk_score"], item["control_id"]
        )
    )

    severity_counts = Counter(
        risk["severity"] for risk in risks
    )

    output = {
        "system_id": report["system_id"],
        "assessment_date": report["assessment_date"],
        "synthetic": True,
        "catalog_version": report["catalog_version"],
        "catalog_sha256": report["catalog_sha256"],
        "evidence_sha256": evidence_hash,
        "assessment_sha256": hashlib.sha256(
            ASSESSMENT.read_bytes()
        ).hexdigest(),
        "risk_policy_sha256": hashlib.sha256(
            POLICY.read_bytes()
        ).hexdigest(),
        "risk_model": "Demonstration likelihood x impact",
        "summary": {
            "open_risks": len(risks),
            "critical": severity_counts["CRITICAL"],
            "high": severity_counts["HIGH"],
            "moderate": severity_counts["MODERATE"],
            "low": severity_counts["LOW"],
            "pending_review": len(review_queue)
        },
        "risks": risks,
        "review_queue": review_queue
    }

    OUTPUT.parent.mkdir(
        parents=True, exist_ok=True
    )

    OUTPUT.write_text(
        json.dumps(output, indent=2),
        encoding="utf-8"
    )

    columns = [
        "finding_id",
        "control_id",
        "control_title",
        "findings",
        "severity",
        "risk_score",
        "owner",
        "remediation",
        "milestone",
        "identified_date",
        "target_date",
        "status",
        "residual_risk"
    ]

    with POAM.open(
        "w", newline="", encoding="utf-8-sig"
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=columns,
            extrasaction="ignore"
        )

        writer.writeheader()

        for risk in risks:
            row = dict(risk)
            row["findings"] = "; ".join(risk["findings"])
            writer.writerow(row)

    print("\n=== FAIS RISK REGISTER ===\n")

    for risk in risks:
        print(
            f'{risk["control_id"]:8} '
            f'{risk["severity"]:10} '
            f'Score: {risk["risk_score"]:2}/25'
        )

        print("         Owner:", risk["owner"])
        print("         Target:", risk["target_date"])
        print("         Action:", risk["remediation"])

    print("\n=== RISK SUMMARY ===")

    for key, value in output["summary"].items():
        print(f"{key.upper():20} {value}")

    print("\n=== PENDING ASSESSMENT REVIEW ===")

    for item in review_queue:
        print(
            item["control_id"].upper(),
            item["status"]
        )

    print("\nRisk register:", OUTPUT)
    print("POA&M draft:", POAM)
    print("Risk assessment completed successfully.")


if __name__ == "__main__":
    main()
