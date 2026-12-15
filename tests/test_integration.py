import csv
import json
import sqlite3
import unittest
import hashlib
from pathlib import Path
from collections import Counter
from html.parser import HTMLParser

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports/generated"


def load_json(path):
    return json.loads(
        path.read_text(encoding="utf-8-sig")
    )


class LinkParser(HTMLParser):

    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self.links.append(href)


class IntegrationTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.assessment = load_json(
            REPORTS / "assessment_results.json"
        )

        cls.risk = load_json(
            REPORTS / "risk_register.json"
        )

    def test_catalog_database(self):
        database = ROOT / "database/nist_controls.sqlite"

        conn = sqlite3.connect(
            database.as_uri() + "?mode=ro", uri=True
        )

        try:
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) FROM security_controls"
                ).fetchone()[0],
                1196
            )

            self.assertEqual(
                conn.execute(
                    "PRAGMA integrity_check"
                ).fetchone()[0],
                "ok"
            )

            self.assertEqual(
                conn.execute(
                    "PRAGMA foreign_key_check"
                ).fetchall(),
                []
            )
        finally:
            conn.close()

    def test_assessment_counts(self):
        expected = {
            "PASS": 5,
            "FAIL": 5,
            "MANUAL_REVIEW": 1,
            "INSUFFICIENT_EVIDENCE": 1
        }

        actual = Counter(
            r["check_status"]
            for r in self.assessment["results"]
        )

        self.assertEqual(actual, Counter(expected))
        self.assertEqual(
            actual, Counter(self.assessment["summary"])
        )

    def test_risk_counts(self):
        self.assertEqual(
            self.risk["summary"],
            {
                "open_risks": 5,
                "critical": 2,
                "high": 2,
                "moderate": 1,
                "low": 0,
                "pending_review": 2
            }
        )

    def test_evidence_hash(self):
        path = ROOT / "evidence/synthetic_evidence.json"

        actual = hashlib.sha256(
            path.read_bytes()
        ).hexdigest()

        self.assertEqual(
            actual,
            self.assessment["evidence_sha256"]
        )

    def test_assessment_hash(self):
        actual = hashlib.sha256(
            (REPORTS / "assessment_results.json").read_bytes()
        ).hexdigest()

        self.assertEqual(
            actual,
            self.risk["assessment_sha256"]
        )

    def test_poam_records(self):
        with (REPORTS / "poam_draft.csv").open(
            encoding="utf-8-sig", newline=""
        ) as file:
            records = list(csv.DictReader(file))

        self.assertEqual(len(records), 5)

        self.assertEqual(
            {r["finding_id"] for r in records},
            {r["finding_id"] for r in self.risk["risks"]}
        )

    def test_traceability_records(self):
        with (
            REPORTS / "Control_Traceability_Matrix.csv"
        ).open(encoding="utf-8-sig", newline="") as file:
            records = list(csv.DictReader(file))

        self.assertEqual(len(records), 12)

    def test_evidence_inventory(self):
        with (
            REPORTS / "Evidence_Inventory.csv"
        ).open(encoding="utf-8-sig", newline="") as file:
            records = list(csv.DictReader(file))

        self.assertEqual(len(records), 13)

    def test_dashboard_report_links(self):
        document = (
            REPORTS / "dashboard.html"
        ).read_text(encoding="utf-8")

        parser = LinkParser()
        parser.feed(document)

        self.assertEqual(len(parser.links), 9)

        for link in parser.links:
            self.assertTrue(
                (REPORTS / link).is_file(),
                f"Missing linked report: {link}"
            )

    def test_no_authorization_claim(self):
        for result in self.assessment["results"]:
            self.assertEqual(
                result["overall_control_status"],
                "NOT_DETERMINED"
            )


if __name__ == "__main__":
    unittest.main()
