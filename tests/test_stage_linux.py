import importlib.util
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("stage_linux", ROOT / "scripts/setup/stage_linux.py")
stage_linux = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage_linux)


class StagingTests(unittest.TestCase):
    def test_stage_contains_application_only_and_refuses_existing_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sentinelflow"
            self.assertEqual(stage_linux.stage(ROOT, target), len(stage_linux.FILES))
            self.assertTrue((target / "scripts/sentinelflow.py").is_file())
            self.assertFalse((target / "ml/models").exists())
            self.assertFalse((target / "sample-data").exists())
            result = subprocess.run(
                [sys.executable, str(target / "scripts/sentinelflow.py"), "--config",
                 str(target / "config/sentinelflow.example.json"), "check-config"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            dashboard = subprocess.run(
                [sys.executable, str(target / "scripts/setup/check_dashboard.py")],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(dashboard.returncode, 0, dashboard.stderr)
            with self.assertRaises(FileExistsError):
                stage_linux.stage(ROOT, target)

    def test_refuses_staging_inside_source_tree(self):
        with self.assertRaises(ValueError):
            stage_linux.stage(ROOT, ROOT / "staged-copy")


if __name__ == "__main__":
    unittest.main()
