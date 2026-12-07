import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from security_audit import audit


class SecurityAuditTests(unittest.TestCase):
    def run_audit(self, vulnerabilities=None, warnings=None, strict=False, status=None):
        vulnerabilities = vulnerabilities or []
        report = {
            "lockfile": {"dependency-count": 10},
            "vulnerabilities": {"list": vulnerabilities},
            "warnings": warnings or {},
        }
        result = subprocess.CompletedProcess(
            [], int(bool(vulnerabilities)) if status is None else status,
            json.dumps(report), "",
        )
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory) / "summary.md"
            with (
                contextlib.chdir(directory),
                patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}),
                patch("security_audit.subprocess.run", return_value=result),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                code = audit(strict)
                self.assertEqual(json.loads(Path("audit-report.json").read_text()), report)
                return code, summary.read_text()

    def test_clean_audit(self):
        code, summary = self.run_audit(strict=True)
        self.assertEqual(code, 0)
        self.assertIn("**0 vulnerabilities**", summary)

    def test_vulnerability_is_visible_without_blocking_pr(self):
        code, summary = self.run_audit([self.finding()])
        self.assertEqual(code, 0)
        self.assertIn("RUSTSEC-2026-0650", summary)
        self.assertIn("serde_json", summary)
        self.assertIn("&gt;=1.0.157", summary)

    def test_scheduled_audit_fails_on_vulnerability(self):
        code, _ = self.run_audit([self.finding()], strict=True)
        self.assertEqual(code, 1)

    def test_yanked_warning_is_reported(self):
        code, summary = self.run_audit(warnings={
            "yanked": [{"package": {"name": "example", "version": "1.0.0"}}]
        })
        self.assertEqual(code, 0)
        self.assertIn("**1 warnings**", summary)
        self.assertIn("yanked", summary)

    def test_operational_failure_is_not_hidden(self):
        with self.assertRaises(RuntimeError):
            self.run_audit(status=1)

    def test_invalid_report_is_not_hidden(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            contextlib.chdir(directory),
            patch("security_audit.subprocess.run", return_value=
                  subprocess.CompletedProcess([], 1, "", "")),
        ):
            with self.assertRaises(json.JSONDecodeError):
                audit()

    @staticmethod
    def finding():
        return {
            "package": {"name": "serde_json", "version": "1.0.154"},
            "advisory": {"id": "RUSTSEC-2026-0650", "title": "Stack overflow"},
            "versions": {"patched": [">=1.0.157"]},
        }


if __name__ == "__main__":
    unittest.main()
