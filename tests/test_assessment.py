import unittest

from src.assessment_engine import (
    assess_records,
    build_rules
)


POLICY = {
    "inactive_account_days": 90,
    "vulnerability_scan_interval_days": 30,
    "critical_patch_deadline_days": 15,
    "backup_interval_hours": 24,
    "audit_review_interval_days": 7
}


class AssessmentTests(unittest.TestCase):

    def setUp(self):
        self.rules = build_rules(POLICY)

    def check(self, control, records, expected):
        status, findings = assess_records(
            records, self.rules[control]
        )
        self.assertEqual(status, expected)
        self.assertTrue(findings)

    def test_valid_account(self):
        self.check("ac-2", [{
            "id": "U1",
            "terminated": False,
            "inactive_days": 10
        }], "PASS")

    def test_terminated_account(self):
        self.check("ac-2", [{
            "id": "U1",
            "terminated": True,
            "inactive_days": 10
        }], "FAIL")

    def test_inactive_account(self):
        self.check("ac-2", [{
            "id": "U1",
            "terminated": False,
            "inactive_days": 91
        }], "FAIL")

    def test_account_boundary(self):
        self.check("ac-2", [{
            "id": "U1",
            "terminated": False,
            "inactive_days": 90
        }], "PASS")

    def test_unauthorized_access(self):
        self.check("ac-3", [{
            "id": "A1",
            "access_authorized": False
        }], "FAIL")

    def test_unapproved_privilege(self):
        self.check("ac-6", [{
            "id": "A1",
            "privilege_approved": False
        }], "FAIL")

    def test_empty_evidence(self):
        self.check("si-4", [], "INSUFFICIENT_EVIDENCE")

    def test_null_evidence(self):
        self.check("si-4", None, "INSUFFICIENT_EVIDENCE")

    def test_invalid_record(self):
        self.check("si-4", ["invalid"], "INSUFFICIENT_EVIDENCE")

    def test_missing_id(self):
        self.check("si-4", [{
            "monitoring_enabled": True
        }], "INSUFFICIENT_EVIDENCE")

    def test_duplicate_ids(self):
        self.check("si-4", [
            {"id": "M1", "monitoring_enabled": True},
            {"id": "M1", "monitoring_enabled": True}
        ], "INSUFFICIENT_EVIDENCE")

    def test_missing_field(self):
        self.check("si-4", [{
            "id": "M1"
        }], "INSUFFICIENT_EVIDENCE")

    def test_invalid_boolean(self):
        self.check("si-4", [{
            "id": "M1",
            "monitoring_enabled": "true"
        }], "INSUFFICIENT_EVIDENCE")

    def test_negative_scan_age(self):
        self.check("ra-5", [{
            "id": "S1",
            "last_scan_days": -5
        }], "INSUFFICIENT_EVIDENCE")

    def test_scan_boundary(self):
        self.check("ra-5", [{
            "id": "S1",
            "last_scan_days": 30
        }], "PASS")

    def test_overdue_scan(self):
        self.check("ra-5", [{
            "id": "S1",
            "last_scan_days": 31
        }], "FAIL")

    def test_boolean_as_integer(self):
        self.check("ra-5", [{
            "id": "S1",
            "last_scan_days": True
        }], "INSUFFICIENT_EVIDENCE")

    def test_patch_within_deadline(self):
        self.check("si-2", [{
            "id": "P1",
            "critical_patch_outstanding": True,
            "patch_age_days": 10
        }], "PASS")

    def test_patch_boundary(self):
        self.check("si-2", [{
            "id": "P1",
            "critical_patch_outstanding": True,
            "patch_age_days": 15
        }], "PASS")

    def test_overdue_patch(self):
        self.check("si-2", [{
            "id": "P1",
            "critical_patch_outstanding": True,
            "patch_age_days": 22
        }], "FAIL")

    def test_installed_patch(self):
        self.check("si-2", [{
            "id": "P1",
            "critical_patch_outstanding": False,
            "patch_age_days": 100
        }], "PASS")

    def test_missing_patch_status(self):
        self.check("si-2", [{
            "id": "P1",
            "patch_age_days": 10
        }], "INSUFFICIENT_EVIDENCE")

    def test_missing_patch_age(self):
        self.check("si-2", [{
            "id": "P1",
            "critical_patch_outstanding": True
        }], "INSUFFICIENT_EVIDENCE")

    def test_overdue_backup(self):
        self.check("cp-9", [{
            "id": "B1",
            "last_successful_backup_hours": 25
        }], "FAIL")

    def test_backup_boundary(self):
        self.check("cp-9", [{
            "id": "B1",
            "last_successful_backup_hours": 24
        }], "PASS")

    def test_failure_with_missing_evidence(self):
        self.check("ac-6", [
            {"id": "A1", "privilege_approved": False},
            {"id": "A2"}
        ], "FAIL")


if __name__ == "__main__":
    unittest.main()
