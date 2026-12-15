import json
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]

SOURCE = ROOT / "data/processed/security_controls.json"
DATABASE = ROOT / "database/nist_controls.sqlite"


def create_database():
    DATABASE.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(DATABASE)
    conn.execute("PRAGMA foreign_keys = ON")

    conn.executescript("""
        CREATE TABLE IF NOT EXISTS catalog_metadata (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS security_controls (
            control_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            family TEXT NOT NULL,
            parent_id TEXT,
            control_type TEXT NOT NULL
                CHECK (control_type IN ('base', 'enhancement')),
            parts_json TEXT NOT NULL,
            parameters_json TEXT NOT NULL,
            properties_json TEXT NOT NULL,
            links_json TEXT NOT NULL,
            FOREIGN KEY (parent_id)
                REFERENCES security_controls(control_id)
                DEFERRABLE INITIALLY DEFERRED
        );

        CREATE INDEX IF NOT EXISTS idx_control_family
            ON security_controls(family);

        CREATE INDEX IF NOT EXISTS idx_control_type
            ON security_controls(control_type);

        CREATE INDEX IF NOT EXISTS idx_control_parent
            ON security_controls(parent_id);
    """)

    return conn


def import_controls(conn, data):
    controls = data["controls"]

    if len(controls) != data["total_controls"]:
        raise ValueError("Source control count mismatch")

    with conn:
        conn.execute("DELETE FROM security_controls")
        conn.execute("DELETE FROM catalog_metadata")

        for control in controls:
            conn.execute("""
                INSERT INTO security_controls (
                    control_id,
                    title,
                    family,
                    parent_id,
                    control_type,
                    parts_json,
                    parameters_json,
                    properties_json,
                    links_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                control["id"],
                control["title"],
                control["family"],
                control["parent_id"],
                control["type"],
                json.dumps(control["parts"]),
                json.dumps(control["parameters"]),
                json.dumps(control["properties"]),
                json.dumps(control["links"])
            ))

        metadata = {
            **data["source"],
            "total_controls": len(controls),
            "imported_at": datetime.now(
                timezone.utc
            ).isoformat()
        }

        conn.executemany("""
            INSERT INTO catalog_metadata (key, value)
            VALUES (?, ?)
        """, [
            (key, str(value))
            for key, value in metadata.items()
        ])

        count = conn.execute("""
            SELECT COUNT(*) FROM security_controls
        """).fetchone()[0]

        if count != len(controls):
            raise ValueError("Database control count mismatch")

        violations = conn.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        if violations:
            raise ValueError(
                f"Foreign key violations: {violations}"
            )


def verify_database(conn):
    print("\n=== DATABASE VALIDATION ===")

    integrity = conn.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0]

    print("Database integrity:", integrity)

    if integrity != "ok":
        raise ValueError("Database integrity check failed")

    violations = conn.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()

    print("Foreign key violations:", len(violations))

    if violations:
        raise ValueError("Foreign key validation failed")

    total = conn.execute("""
        SELECT COUNT(*) FROM security_controls
    """).fetchone()[0]

    families = conn.execute("""
        SELECT COUNT(DISTINCT family)
        FROM security_controls
    """).fetchone()[0]

    print("Total controls:", total)
    print("Control families:", families)

    print("\n=== CONTROL TYPES ===")

    for row in conn.execute("""
        SELECT control_type, COUNT(*)
        FROM security_controls
        GROUP BY control_type
        ORDER BY control_type
    """):
        print(f"{row[0]:15} {row[1]}")

    print("\n=== CONTROLS BY FAMILY ===")

    for row in conn.execute("""
        SELECT family, COUNT(*)
        FROM security_controls
        GROUP BY family
        ORDER BY family
    """):
        print(f"{row[0].upper():10} {row[1]}")

    print("\nDatabase validation passed.")


def main():
    data = json.loads(
        SOURCE.read_text(encoding="utf-8")
    )

    conn = create_database()

    try:
        import_controls(conn, data)
        verify_database(conn)
    finally:
        conn.close()

    print("\nDatabase:", DATABASE)
    print("Database size:", DATABASE.stat().st_size, "bytes")
    print("Database initialization completed successfully.")


if __name__ == "__main__":
    main()
