import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/setup"))
import install_app


class ApplicationInstallTests(unittest.TestCase):
    def test_installs_new_prefix_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory) / "sentinelflow"
            self.assertGreater(install_app.install(prefix), 0)
            self.assertTrue((prefix / "app/scripts/sentinelflow.py").is_file())
            self.assertTrue((prefix / "bin/sentinelflow").is_file())
            self.assertFalse((prefix / "app/sample-data").exists())
            if os.name == "posix":
                result = subprocess.run([str(prefix / "bin/sentinelflow"), "--help"], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
            with self.assertRaises(FileExistsError):
                install_app.install(prefix)

    def test_refuses_installation_inside_source(self):
        with self.assertRaises(ValueError):
            install_app.install(ROOT / "installation")

    def test_selected_requirements_are_forwarded_to_bootstrap(self):
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory) / "sentinelflow"
            requirements = Path(directory) / "requirements.txt"
            requirements.write_text("example==1.0\n", encoding="utf-8")
            with mock.patch.object(install_app.subprocess, "run") as run:
                install_app.install(prefix, requirements)
            command = run.call_args.args[0]
            self.assertEqual(command[command.index("--requirements") + 1], str(requirements))
            self.assertEqual(command[command.index("--venv") + 1], str(prefix / "venv"))
            self.assertTrue(run.call_args.kwargs["check"])

    @unittest.skipUnless(os.name == "posix", "wrapper requires POSIX shell")
    def test_installed_wrapper_prefers_prefix_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory) / "sentinelflow"
            install_app.install(prefix)
            bindir = prefix / "venv/bin"
            bindir.mkdir(parents=True)
            interpreter = bindir / "python3"
            interpreter.write_text("#!/bin/sh\nprintf 'environment selected\\n'\n", encoding="utf-8")
            interpreter.chmod(0o755)
            result = subprocess.run([str(prefix / "bin/sentinelflow"), "--help"], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "environment selected")


if __name__ == "__main__":
    unittest.main()
