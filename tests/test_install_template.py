import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch

PATH = Path(__file__).resolve().parents[1] / "scripts/setup/install_template.py"
spec = importlib.util.spec_from_file_location("install_template", PATH)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class TemplateInstallerTests(unittest.TestCase):
    @patch.object(module, "urlopen")
    def test_create_only_and_verified_tls(self, urlopen):
        urlopen.return_value.__enter__.return_value = io.BytesIO(b'{"acknowledged":true}')
        module.install("https://localhost:9200", "elastic", "secret")
        request = urlopen.call_args.args[0]
        self.assertEqual(request.method, "PUT")
        self.assertEqual(request.full_url, "https://localhost:9200/_index_template/sentinelflow-alerts?create=true")
        self.assertTrue(urlopen.call_args.kwargs["context"].check_hostname)
        self.assertEqual(urlopen.call_args.kwargs["timeout"], 30)

    @patch.object(module, "urlopen")
    def test_rejects_insecure_url_before_network_request(self, urlopen):
        with self.assertRaises(ValueError):
            module.install("http://localhost:9200", "elastic", "secret")
        urlopen.assert_not_called()

    @patch.object(module, "urlopen")
    def test_requires_acknowledgement(self, urlopen):
        urlopen.return_value.__enter__.return_value = io.BytesIO(b'{"acknowledged":false}')
        with self.assertRaises(ValueError):
            module.install("https://localhost:9200", "elastic", "secret")


if __name__ == "__main__":
    unittest.main()
