import csv
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from access_review import ReviewError, load_sensitive_roles, review_rows, write_report  # noqa: E402


class AccessReviewTests(unittest.TestCase):
    def write_csv(self, directory, text):
        path = Path(directory) / "input.csv"
        path.write_text(text, encoding="utf-8")
        return path

    def test_all_findings_and_reference_date(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = self.write_csv(tmp,
                "username,locked,valid_to,last_logon,roles\n"
                "locked,true,2026-12-01,2026-11-30,Z_USER\n"
                "expired,false,2026-12-26,2026-11-30,Z_USER\n"
                "inactive,false,,2026-08-01,Z_USER\n"
                "no_login,false,,,\n"
                "privileged,false,,2026-11-30,Z_ADMIN\n"
                "okay,false,2026-12-27,2026-09-28,Z_USER\n")
            result = review_rows(source, date(2026, 12, 27), 90, {"z_admin"})
            by_user = {row["username"]: row for row in result}
            self.assertIn("USUARIO_BLOQUEADO", by_user["locked"]["findings"])
            self.assertIn("CONTA_EXPIRADA", by_user["expired"]["findings"])
            self.assertIn("CONTA_INATIVA", by_user["inactive"]["findings"])
            self.assertIn("SEM_REGISTRO_DE_LOGIN", by_user["no_login"]["findings"])
            self.assertIn("ROLE_SENSIVEL:Z_ADMIN", by_user["privileged"]["findings"])
            self.assertEqual("SEM_ALERTAS_NAS_REGRAS_CONFIGURADAS", by_user["okay"]["review_status"])
            # Exactly 90 days since 2026-09-28; boundary is not inactive.
            self.assertNotIn("CONTA_INATIVA", by_user["okay"]["findings"])

    def test_roles_load_case_insensitively_and_comments_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            role_file = Path(tmp) / "roles.txt"
            role_file.write_text("# comment\nZ_Admin\n\nSAP_ALL\n", encoding="utf-8")
            self.assertEqual({"z_admin", "sap_all"}, load_sensitive_roles(role_file))

    def test_invalid_date_boolean_duplicate_and_missing_column_rejected(self):
        samples = [
            ("username,locked,valid_to,last_logon,roles\nu,false,2026-13-01,,\n", "YYYY-MM-DD"),
            ("username,locked,valid_to,last_logon,roles\nu,maybe,,,\n", "locked"),
            ("username,locked,valid_to,last_logon,roles\nu,false,,,\nU,false,,,\n", "duplicado"),
            ("username,locked,valid_to,last_logon\nu,false,,,\n", "ausentes"),
        ]
        for content, expected in samples:
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp:
                source = self.write_csv(tmp, content)
                with self.assertRaisesRegex(ReviewError, expected):
                    review_rows(source, date(2026, 12, 27), 90, set())

    def test_csv_export_and_formula_neutralization(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = self.write_csv(tmp,
                "username,full_name,locked,valid_to,last_logon,roles\n"
                "=2+2,+Injected,false,,,\n")
            result = review_rows(source, date(2026, 12, 27), 90, set())
            self.assertEqual("'=2+2", result[0]["username"])
            self.assertEqual("'+Injected", result[0]["full_name"])
            out = Path(tmp) / "report.csv"
            write_report(out, result)
            with out.open(encoding="utf-8", newline="") as handle:
                row = next(csv.DictReader(handle))
            self.assertEqual("'=2+2", row["username"])
            self.assertIn("SEM_REGISTRO_DE_LOGIN", row["findings"])

    def test_empty_rows_skipped_and_negative_limit_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = self.write_csv(tmp, "username,locked,valid_to,last_logon,roles\n\n")
            self.assertEqual([], review_rows(source, date(2026, 12, 27), 90, set()))
            with self.assertRaisesRegex(ReviewError, "zero ou maior"):
                review_rows(source, date(2026, 12, 27), -1, set())


if __name__ == "__main__":
    unittest.main()
