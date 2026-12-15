import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("sentinelflow_cli", ROOT / "scripts/sentinelflow.py")
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


class CommandTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((ROOT / "config/sentinelflow.example.json").read_text(encoding="utf-8"))

    def test_list_interfaces_does_not_require_configuration(self):
        with mock.patch.object(cli.socket, "if_nameindex", return_value=[(1, "lo"), (2, "eth0")]), \
             mock.patch.object(cli, "load_config") as load:
            self.assertEqual(cli.main(["interfaces"]), 0)
            load.assert_not_called()

    def test_check_install_reports_missing_prerequisites(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(self.config), encoding="utf-8")
            with mock.patch.object(cli.socket, "if_nameindex", return_value=[]), \
                 mock.patch.object(cli.shutil, "which", return_value=None):
                self.assertEqual(cli.main(["--config", str(path), "check-install"]), 1)

    def test_interface_state_handles_unavailable_information(self):
        with mock.patch.object(cli.Path, "read_text", side_effect=FileNotFoundError):
            self.assertEqual(cli.interface_state("eth0"), "unknown")

    def test_interface_state_reports_linux_state(self):
        with mock.patch.object(cli.Path, "read_text", return_value="up\n"):
            self.assertEqual(cli.interface_state("eth0"), "up")

    def test_init_creates_config_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            args = ["--config", str(path), "init-config", "--network", "192.168.1.0/24",
                    "--capture-interface", "eth0", "--elasticsearch-ca", "/ca.pem"]
            self.assertEqual(cli.main(args), 0)
            initial = path.read_text(encoding="utf-8")
            self.assertEqual(cli.load_config(path)["network"], "192.168.1.0/24")
            self.assertEqual(cli.main(args), 1)
            self.assertEqual(path.read_text(encoding="utf-8"), initial)

    def test_service_status_reports_unavailable_command(self):
        with mock.patch.object(cli.subprocess, "run", side_effect=FileNotFoundError):
            self.assertEqual(cli.service_status(["systemctl", "is-active", "zeek"]), "unavailable")

    def test_service_status_reports_success(self):
        with mock.patch.object(cli.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = "active\n"
            self.assertEqual(cli.service_status(["systemctl", "is-active", "zeek"]), "active")

    def test_inactive_service_is_not_reported_as_unavailable(self):
        with mock.patch.object(cli.subprocess, "run") as run:
            run.return_value.returncode = 3
            run.return_value.stdout = "inactive\n"
            self.assertEqual(cli.service_status(["systemctl", "is-active", "zeek"]), "inactive")

    def test_docker_permission_denied_is_not_reported_as_stopped(self):
        with mock.patch.object(cli.subprocess, "run") as run:
            run.return_value.returncode = 1
            run.return_value.stderr = "permission denied while connecting to Docker"
            self.assertEqual(cli.service_status(["docker", "inspect", "test"]),
                             "unknown (Docker access denied for current user)")

    def test_invalid_network_is_rejected(self):
        self.config["network"] = "invalid"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(self.config), encoding="utf-8")
            with self.assertRaises(ValueError):
                cli.load_config(path)

    def test_detect_forwards_network_and_connection(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(self.config), encoding="utf-8")
            args = ["--config", str(path), "detect", "--start", "a", "--end", "b", "--host", "192.168.1.2",
                    "--model-dir", "/model", "--baseline", "/baseline", "--output-dir", "/output"]
            with mock.patch.dict(cli.os.environ, {"SENTINELFLOW_ES_USERNAME": "user", "SENTINELFLOW_ES_PASSWORD": "secret"}), \
                 mock.patch.object(cli.subprocess, "run") as run:
                run.return_value.returncode = 0
                self.assertEqual(cli.main(args), 0)
                command = run.call_args.args[0]
                self.assertEqual(command[command.index("--network") + 1], "192.168.1.0/24")
                self.assertEqual(run.call_args.kwargs["env"]["SENTINELFLOW_ES_CA"], self.config["elasticsearch_ca"])
                self.assertNotIn("secret", command)

    def test_baseline_forwards_hosts_and_propagates_exit_code(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(self.config), encoding="utf-8")
            args = ["--config", str(path), "baseline", "--start", "a", "--end", "b",
                    "--output-dir", "/output", "--host", "192.168.1.2", "--require-suricata"]
            with mock.patch.dict(cli.os.environ, {"SENTINELFLOW_ES_USERNAME": "user", "SENTINELFLOW_ES_PASSWORD": "secret"}), \
                 mock.patch.object(cli.subprocess, "run") as run:
                run.return_value.returncode = 7
                self.assertEqual(cli.main(args), 7)
                command = run.call_args.args[0]
                self.assertEqual(command[command.index("--host") + 1], "192.168.1.2")
                self.assertIn("--require-suricata", command)
                self.assertEqual(command[command.index("--network") + 1], "192.168.1.0/24")

    def test_training_uses_current_python_without_elasticsearch_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(self.config), encoding="utf-8")
            args = ["--config", str(path), "train", "--input", "/baseline.csv", "--output-dir", "/model",
                    "--host", "192.168.1.2", "--n-estimators", "80"]
            with mock.patch.dict(cli.os.environ, {}, clear=True), mock.patch.object(cli.subprocess, "run") as run:
                run.return_value.returncode = 0
                self.assertEqual(cli.main(args), 0)
                command = run.call_args.args[0]
                self.assertEqual(command[0], cli.sys.executable)
                self.assertEqual(command[command.index("--n-estimators") + 1], "80")

    def test_prepare_invokes_feature_preparation_without_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(self.config), encoding="utf-8")
            args = ["--config", str(path), "prepare", "--input", "/baseline.csv", "--output", "/prepared.csv",
                    "--host", "192.168.1.2"]
            with mock.patch.dict(cli.os.environ, {}, clear=True), mock.patch.object(cli.subprocess, "run") as run:
                run.return_value.returncode = 0
                self.assertEqual(cli.main(args), 0)
                command = run.call_args.args[0]
                self.assertEqual(command[0], cli.sys.executable)
                self.assertEqual(command[command.index("--output") + 1], "/prepared.csv")


if __name__ == "__main__":
    unittest.main()
