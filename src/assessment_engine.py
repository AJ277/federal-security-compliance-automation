import json
import hashlib
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]

CONFIG = ROOT / "config/system.json"
EVIDENCE = ROOT / "evidence/synthetic_evidence.json"
OBJECTIVES = ROOT / "data/processed/assessment_objectives.json"
OUTPUT = ROOT / "reports/generated/assessment_results.json"


def load_json(path):
    return json.loads(
        path.read_text(encoding="utf-8-sig")
    )


def build_rules(policy):
    return {
        "ac-2": [
            ("terminated", bool, "eq", False),
            ("inactive_days", int, "max",
             policy["inactive_account_days"])
        ],
        "ac-3": [
            ("access_authorized", bool, "eq", True)
        ],
        "ac-6": [
            ("privilege_approved", bool, "eq", True)
        ],
        "au-2": [
            ("authentication_logging", bool, "eq", True),
            ("administrative_logging", bool, "eq", True),
            ("account_change_logging", bool, "eq", True)
        ],
        "au-6": [
            ("last_review_days", int, "max",
             policy["audit_review_interval_days"])
        ],
        "cm-2": [
            ("baseline_documented", bool, "eq", True),
            ("baseline_approved", bool, "eq", True)
        ],
        "ia-2": [
            ("unique_identity", bool, "eq", True),
            ("authentication_verified", bool, "eq", True)
        ],
        "ra-5": [
            ("last_scan_days", int, "max",
             policy["vulnerability_scan_interval_days"])
        ],
        "si-2": [
            ("patch_age_days", int, "max_if_outstanding",
             policy["critical_patch_deadline_days"])
        ],
        "si-4": [
            ("monitoring_enabled", bool, "eq", True)
        ],
        "cp-9": [
            ("last_successful_backup_hours", int, "max",
             policy["backup_interval_hours"])
        ]
    }


def assess_records(records, rules):
    if not isinstance(records, list) or not records:
        return "INSUFFICIENT_EVIDENCE", [
            "No usable evidence records supplied"
        ]

    failures = []
    missing = []
    seen_ids = set()

    for record in records:
        if not isinstance(record, dict):
            missing.append("Invalid evidence record")
            continue

        record_id = record.get("id")

        if not isinstance(record_id, str) or not record_id:
            missing.append("Evidence ID missing")
            continue

        if record_id in seen_ids:
            missing.append(f"{record_id}: duplicate evidence ID")
            continue

        seen_ids.add(record_id)

        for field, expected_type, operator, expected in rules:
            if operator == "max_if_outstanding":
                outstanding = record.get(
                    "critical_patch_outstanding"
                )

                if type(outstanding) is not bool:
                    missing.append(
                        f"{record_id}: patch status missing or invalid"
                    )
                    continue

                if not outstanding:
                    continue

                operator = "max"

            value = record.get(field)

            if type(value) is not expected_type:
                missing.append(
                    f"{record_id}: {field} missing or invalid"
                )
                continue

            if expected_type is int and value < 0:
                missing.append(
                    f"{record_id}: {field} cannot be negative"
                )
                continue

            if operator == "eq":
                passed = value == expected
            elif operator == "max":
                passed = value <= expected
            else:
                raise ValueError("Unsupported rule operator")

            if not passed:
                failures.append(
                    f"{record_id}: {field}={value}; "
                    f"required {operator} {expected}"
                )

    if failures:
        return "FAIL", failures + missing

    if missing:
        return "INSUFFICIENT_EVIDENCE", missing

    return "PASS", ["All defined evidence checks passed"]


def main():
    config = load_json(CONFIG)
    evidence = load_json(EVIDENCE)
    objectives = load_json(OBJECTIVES)

    if evidence.get("synthetic") is not True:
        raise ValueError("Only synthetic evidence is permitted")

    if evidence["system_id"] != config["system_id"]:
        raise ValueError("Evidence system ID mismatch")

    if objectives["system_id"] != config["system_id"]:
        raise ValueError("Assessment system ID mismatch")

    policy = config["policy_parameters"]

    for key in [
        "inactive_account_days",
        "vulnerability_scan_interval_days",
        "critical_patch_deadline_days",
        "backup_interval_hours",
        "audit_review_interval_days"
    ]:
        if type(policy[key]) is not int or policy[key] < 0:
            raise ValueError(f"Invalid policy parameter: {key}")

    rules = build_rules(policy)

    catalog = {
        item["control_id"]: item
        for item in objectives["controls"]
    }

    objective_mapping = {
        "ac-2": ["ac-2_obj.f-4"],
        "ra-5": ["ra-5_obj.a-2"],
        "cp-9": ["cp-9_obj.b"]
    }

    results = []

    for control_id in config["assessment_scope"]:
        control = catalog[control_id]
        records = evidence["records"].get(control_id, [])

        if control_id == "ir-4":
            status = "MANUAL_REVIEW"
            findings = [
                "Human review of incident handling "
                "procedures and effectiveness required"
            ]

        elif control_id not in rules:
            status = "NOT_ASSESSED"
            findings = ["No automated assessment rule"]

        else:
            status, findings = assess_records(
                records, rules[control_id]
            )

        mapped_ids = objective_mapping.get(control_id, [])

        available_ids = {
            obj["id"] for obj in control["objectives"]
        }

        if not set(mapped_ids).issubset(available_ids):
            raise ValueError(
                f"Invalid objective mapping: {control_id}"
            )

        results.append({
            "control_id": control_id,
            "title": control["title"],
            "check_status": status,
            "overall_control_status": "NOT_DETERMINED",
            "findings": findings,
            "mapped_objective_ids": mapped_ids,
            "mapping_level": (
                "partial_objective"
                if mapped_ids else "control_only"
            ),
            "objective_nodes_available": len(
                control["objectives"]
            ),
            "evidence_ids": [
                record["id"] for record in (
                    records if isinstance(records, list) else []
                )
                if isinstance(record, dict)
                and isinstance(record.get("id"), str)
                and record["id"]
            ]
        })

    counts = Counter(
        result["check_status"] for result in results
    )

    report = {
        "system_id": config["system_id"],
        "assessment_date": evidence["assessment_date"],
        "synthetic": True,
        "catalog_version": objectives["catalog_version"],
        "catalog_sha256": objectives["catalog_sha256"],
        "evidence_sha256": hashlib.sha256(
            EVIDENCE.read_bytes()
        ).hexdigest(),
        "policy_parameters": policy,
        "summary": dict(counts),
        "results": results
    }

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    OUTPUT.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print("\n=== FAIS SECURITY ASSESSMENT ===\n")

    for result in results:
        print(
            f'{result["control_id"].upper():8} '
            f'{result["check_status"]:24} '
            f'{result["title"]}'
        )

        for finding in result["findings"]:
            print(f"         - {finding}")

    print("\n=== ASSESSMENT SUMMARY ===")

    for status in [
        "PASS", "FAIL", "INSUFFICIENT_EVIDENCE",
        "MANUAL_REVIEW", "NOT_ASSESSED"
    ]:
        print(f"{status:24} {counts[status]}")

    print("\nControls reviewed:", len(results))
    print("Overall control satisfaction: NOT DETERMINED")
    print("Evidence SHA256:", report["evidence_sha256"])
    print("Report:", OUTPUT)
    print("Assessment execution completed successfully.")


if __name__ == "__main__":
    main()
