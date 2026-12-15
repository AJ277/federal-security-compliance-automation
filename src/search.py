import argparse
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATABASE = ROOT / "database/nist_controls.sqlite"


def main():
    parser = argparse.ArgumentParser(
        description="NIST Security Control Search"
    )

    group = parser.add_mutually_exclusive_group(
        required=True
    )

    group.add_argument("--id")
    group.add_argument("--family")
    group.add_argument("--search")
    group.add_argument("--enhancements")
    group.add_argument("--summary", action="store_true")

    args = parser.parse_args()

    if not DATABASE.exists():
        raise SystemExit("Run src.database first.")

    conn = sqlite3.connect(
        DATABASE.as_uri() + "?mode=ro",
        uri=True
    )

    try:
        if args.summary:
            rows = conn.execute("""
                SELECT family, COUNT(*)
                FROM security_controls
                GROUP BY family
                ORDER BY family
            """).fetchall()

            for family, count in rows:
                print(f"{family.upper():10} {count}")

            return

        query = """
            SELECT control_id, title, control_type
            FROM security_controls
        """

        if args.id:
            query += " WHERE control_id = ?"
            params = (args.id.lower(),)

        elif args.family:
            query += " WHERE family = ?"
            params = (args.family.lower(),)

        elif args.search:
            query += " WHERE title LIKE ?"
            params = (f"%{args.search}%",)

        elif args.enhancements:
            query += " WHERE parent_id = ?"
            params = (args.enhancements.lower(),)

        query += " ORDER BY control_id"

        rows = conn.execute(query, params).fetchall()

        print("\n=== NIST SECURITY CONTROL SEARCH ===\n")

        for control_id, title, control_type in rows:
            print(
                f"{control_id.upper():15} "
                f"{title} [{control_type}]"
            )

        print(f"\nResults found: {len(rows)}")

    finally:
        conn.close()


if __name__ == "__main__":
    main()
