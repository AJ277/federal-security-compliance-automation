import json
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATABASE = ROOT / "database/nist_controls.sqlite"
CONFIG = ROOT / "config/system.json"
OUTPUT = ROOT / "data/processed/assessment_objectives.json"


def walk_parts(parts):
    for part in parts:
        yield part
        yield from walk_parts(part.get("parts", []))


def extract_assessment(control_id, title, parts):
    objectives = []
    methods = []

    for part in walk_parts(parts):
        name = part.get("name", "")

        if name in ("assessment-objective", "objective"):
            objectives.append({
                "id": part.get("id"),
                "prose": part.get("prose", ""),
                "properties": part.get("props", [])
            })

        elif name in ("assessment-method", "assessment"):
            method = next(
                (
                    prop.get("value")
                    for prop in part.get("props", [])
                    if prop.get("name") == "method"
                ),
                "UNSPECIFIED"
            )

            methods.append({
                "id": part.get("id"),
                "method": method,
                "content": part
            })

    return {
        "control_id": control_id,
        "title": title,
        "objectives": objectives,
        "methods": methods
    }


def main():
    config = json.loads(
        CONFIG.read_text(encoding="utf-8-sig")
    )

    scope = config["assessment_scope"]

    conn = sqlite3.connect(
        DATABASE.as_uri() + "?mode=ro",
        uri=True
    )

    results = []

    try:
        metadata = dict(conn.execute(
            "SELECT key, value FROM catalog_metadata"
        ))

        for control_id in scope:
            row = conn.execute("""
                SELECT control_id, title, parts_json
                FROM security_controls
                WHERE control_id = ?
            """, (control_id,)).fetchone()

            if row is None:
                raise ValueError(
                    f"Control not found: {control_id}"
                )

            results.append(
                extract_assessment(
                    row[0],
                    row[1],
                    json.loads(row[2])
                )
            )

    finally:
        conn.close()

    output = {
        "system_id": config["system_id"],
        "catalog_version": metadata["version"],
        "catalog_sha256": metadata["sha256"],
        "controls": results
    }

    OUTPUT.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    OUTPUT.write_text(
        json.dumps(output, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )

    print("\n=== NIST ASSESSMENT OBJECTIVES ===\n")

    total_objectives = 0
    total_methods = 0
    missing = []

    for result in results:
        objectives = len(result["objectives"])
        methods = len(result["methods"])

        total_objectives += objectives
        total_methods += methods

        if not objectives or not methods:
            missing.append(result["control_id"])

        print(
            f'{result["control_id"].upper():8} '
            f'Objectives: {objectives:3} | '
            f'Methods: {methods:3} | '
            f'{result["title"]}'
        )

    print("\n=== EXTRACTION SUMMARY ===")
    print("Controls processed:", len(results))
    print("Objective nodes extracted:", total_objectives)
    print("Method entries extracted:", total_methods)
    print("Controls missing assessment content:", len(missing))
    print("Output:", OUTPUT)

    if missing:
        raise SystemExit(
            f"Review required for: {missing}"
        )

    print("Assessment extraction completed successfully.")


if __name__ == "__main__":
    main()
