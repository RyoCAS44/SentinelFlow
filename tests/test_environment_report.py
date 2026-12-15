import importlib.util
from pathlib import Path
import unittest
from unittest import mock

PATH = Path(__file__).resolve().parents[1] / "scripts/setup/environment_report.py"
spec = importlib.util.spec_from_file_location("environment_report", PATH)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class EnvironmentReportTests(unittest.TestCase):
    def test_records_versions_and_missing_packages(self):
        def version(name):
            if name == "requests":
                return "1.2.3"
            raise module.importlib.metadata.PackageNotFoundError(name)

        with mock.patch.object(module.importlib.metadata, "version", side_effect=version):
            result = module.report()
        self.assertEqual(result["packages"]["requests"], "1.2.3")
        self.assertIsNone(result["packages"]["numpy"])


if __name__ == "__main__":
    unittest.main()
