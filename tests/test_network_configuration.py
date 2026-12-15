"""The feature CLI must not silently use a network from another deployment."""

from pathlib import Path
import subprocess
import sys
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "ml/src/features.py"


class NetworkConfigurationTests(unittest.TestCase):
    def test_feature_cli_requires_network(self):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--input", "input.ndjson", "--output", "output.csv",
             "--start", "2026-10-24T13:00:00Z", "--end", "2026-10-24T14:00:00Z"],
            capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--network", result.stderr)


if __name__ == "__main__":
    unittest.main()
