"""Preflight handles missing and unavailable local tools without changing state."""

import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "setup"))
import preflight


class PreflightTests(unittest.TestCase):
    def test_dependency_reports_installed_version(self):
        with mock.patch.object(preflight.importlib.util, "find_spec", return_value=object()), \
             mock.patch.object(preflight.importlib.metadata, "version", return_value="1.2.3"):
            self.assertEqual(preflight.dependency_status("package", "module"), (True, "available; version 1.2.3"))

    def test_dependency_without_distribution_metadata(self):
        with mock.patch.object(preflight.importlib.util, "find_spec", return_value=object()), \
             mock.patch.object(preflight.importlib.metadata, "version", side_effect=preflight.importlib.metadata.PackageNotFoundError):
            self.assertEqual(preflight.dependency_status("package", "module"), (True, "module available; distribution version unknown"))

    def test_missing_command_does_not_run(self):
        with mock.patch.object(preflight.shutil, "which", return_value=None), \
             mock.patch.object(preflight.subprocess, "run") as run:
            self.assertEqual(preflight.command_status(["docker", "--version"]), (False, "not found"))
            run.assert_not_called()

    def test_timeout_is_reported(self):
        error = subprocess.TimeoutExpired(["docker", "info"], 10)
        with mock.patch.object(preflight.shutil, "which", return_value="docker"), \
             mock.patch.object(preflight.subprocess, "run", side_effect=error):
            ok, detail = preflight.command_status(["docker", "info"])
        self.assertFalse(ok)
        self.assertIn("timed out", detail)


if __name__ == "__main__":
    unittest.main()
