import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest import mock

PATH = Path(__file__).resolve().parents[1] / "scripts/setup/check_telemetry.py"
spec = importlib.util.spec_from_file_location("check_telemetry", PATH)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class TelemetryTests(unittest.TestCase):
    @mock.patch.object(module, "urlopen")
    def test_exact_dataset_counts_and_verified_https(self, urlopen):
        response = {"_shards": {"failed": 0}, "aggregations": {"datasets": {"buckets": {
            "zeek.connection": {"doc_count": 1}, "zeek.dns": {"doc_count": 0}, "suricata.eve": {"doc_count": 2}}}}}
        urlopen.return_value.__enter__.return_value = io.BytesIO(json.dumps(response).encode())
        result = module.check("https://localhost:9200", None, "user", "secret", 15)
        self.assertEqual(result["zeek.connection"], 1)
        self.assertEqual(result["zeek.dns"], 0)
        self.assertTrue(urlopen.call_args.kwargs["context"].check_hostname)
        self.assertEqual(urlopen.call_args.args[0].method, "POST")

    @mock.patch.object(module, "urlopen")
    def test_rejects_unencrypted_connection(self, urlopen):
        with self.assertRaises(ValueError):
            module.check("http://localhost:9200", None, "user", "secret", 15)
        urlopen.assert_not_called()

    @mock.patch.object(module, "urlopen")
    def test_rejects_partial_results(self, urlopen):
        urlopen.return_value.__enter__.return_value = io.BytesIO(b'{"timed_out":true}')
        with self.assertRaises(ValueError):
            module.check("https://localhost:9200", None, "user", "secret", 15)


if __name__ == "__main__":
    unittest.main()
