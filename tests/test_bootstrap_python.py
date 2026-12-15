"""Safety checks for the isolated Python environment setup."""

import contextlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "setup"))
import bootstrap_python


class BootstrapTests(unittest.TestCase):
    def test_selected_requirements_are_passed_to_pip(self):
        with tempfile.TemporaryDirectory() as parent:
            target = Path(parent) / "environment"
            requirements = Path(parent) / "requirements.txt"
            requirements.write_text("example==1.0\n", encoding="utf-8")
            with mock.patch.object(bootstrap_python.venv, "create"), \
                 mock.patch.object(bootstrap_python.subprocess, "run") as run, \
                 contextlib.redirect_stdout(io.StringIO()):
                result = bootstrap_python.main(["--venv", str(target), "--requirements", str(requirements)])
            self.assertEqual(result, 0)
            self.assertEqual(run.call_args.args[0][-2:], ["-r", str(requirements)])

    def test_existing_directory_is_not_modified(self):
        with tempfile.TemporaryDirectory() as parent:
            target = Path(parent) / "environment"
            target.mkdir()
            marker = target / "keep.txt"
            marker.write_text("keep", encoding="utf-8")
            with mock.patch.object(bootstrap_python.venv, "create") as create, contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    bootstrap_python.main(["--venv", str(target)])
            create.assert_not_called()
            self.assertEqual(marker.read_text(encoding="utf-8"), "keep")

    def test_pip_failure_reports_incomplete_environment(self):
        with tempfile.TemporaryDirectory() as parent:
            target = Path(parent) / "environment"
            error = subprocess.CalledProcessError(1, ["pip"])
            with mock.patch.object(bootstrap_python.venv, "create") as create, \
                 mock.patch.object(bootstrap_python.subprocess, "run", side_effect=error) as run, \
                 contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as stderr:
                result = bootstrap_python.main(["--venv", str(target)])
            self.assertEqual(result, 1)
            create.assert_called_once_with(target, with_pip=True)
            self.assertTrue(run.call_args.kwargs["check"])
            self.assertIn("incomplete environment remains", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
