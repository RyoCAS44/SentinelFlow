import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("check_dashboard", ROOT / "scripts/setup/check_dashboard.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class DashboardExportTests(unittest.TestCase):
    def test_project_export_has_complete_references(self):
        self.assertEqual(module.check(module.DEFAULT_EXPORT), 13)

    def test_missing_reference_is_reported(self):
        dashboard = {"type": "dashboard", "id": "d", "references": [{"type": "lens", "id": "missing"}]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "export.ndjson"
            path.write_text(json.dumps(dashboard) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Missing saved-object reference"):
                module.check(path)


if __name__ == "__main__":
    unittest.main()
