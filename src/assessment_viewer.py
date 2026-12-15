import json
import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SOURCE = ROOT / "data/processed/assessment_objectives.json"


def main():
    parser = argparse.ArgumentParser(
        description="NIST 800-53A Assessment Viewer"
    )

    parser.add_argument("control_id")
    args = parser.parse_args()

    data = json.loads(
        SOURCE.read_text(encoding="utf-8")
    )

    control = next(
        (
            c for c in data["controls"]
            if c["control_id"] == args.control_id.lower()
        ),
        None
    )

    if control is None:
        raise SystemExit("Control not in assessment scope")

    print("\n=== SECURITY CONTROL ===")
    print(control["control_id"].upper())
    print(control["title"])

    print("\n=== ASSESSMENT OBJECTIVES ===")

    for objective in control["objectives"]:
        print(f'\nID: {objective["id"]}')

        if objective["prose"]:
            print(objective["prose"])

    print("\n=== ASSESSMENT METHODS ===")

    for method in control["methods"]:
        print(
            f'Method: {method["method"]} '
            f'| ID: {method["id"]}'
        )

    print("\nAssessment viewer completed.")


if __name__ == "__main__":
    main()
