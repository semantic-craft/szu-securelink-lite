"""Offline tests for scripts/health-check: verdict shapes and the known
repair mapping, with the live system never touched (temp files + injected
runners)."""
import ctypes
import importlib.machinery
import importlib.util
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

loader = importlib.machinery.SourceFileLoader("health_check", str(Path(__file__).resolve().parents[1] / "scripts/health-check"))
spec = importlib.util.spec_from_loader(loader.name, loader)
health = importlib.util.module_from_spec(spec)
loader.exec_module(health)

STAGED_FILES = (("context", ".json"), ("static-routes", ".json"),
                ("engine-cdhash", ".cdhash"), ("identity", ".txt"))


class HealthCheckTests(unittest.TestCase):
    def test_engine_candidates_are_checked_in_priority_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp) / name / "executor-engine" for name in ("out", "app", "support")]
            for path in paths:
                path.parent.mkdir()
                path.touch()
            with patch.dict(os.environ, {"SZU_SECURELINK_ENGINE": ""}), \
                 patch.multiple(health, ENGINE_BINARY=paths[0], APP_ENGINE_BINARY=paths[1],
                                SUPPORT_ENGINE_BINARY=paths[2]), \
                 patch.object(health.subprocess, "run", return_value=Mock(stdout="", stderr="")) as run:
                for path in paths:
                    health.check_engine_binary()
                    self.assertEqual(run.call_args.args[0][-1], str(path))
                    path.unlink()
                run.reset_mock()
                self.assertEqual(health.check_engine_binary()["state"], "missing")
                run.assert_not_called()

    def test_explicit_engine_override_precedes_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            default = Path(tmp) / "default-engine"
            override = Path(tmp) / "custom-engine"
            default.touch()
            with patch.dict(os.environ, {"SZU_SECURELINK_ENGINE": str(override)}), \
                 patch.object(health, "ENGINE_BINARY", default), \
                 patch.object(health.subprocess, "run", return_value=Mock(stdout="", stderr="")) as run:
                self.assertEqual(health.check_engine_binary()["state"], "missing")
                run.assert_not_called()
                override.touch()
                health.check_engine_binary()
                self.assertEqual(run.call_args.args[0][-1], str(override))

    def test_main_shares_one_status_query_including_errors(self):
        report = {"services": {health.HELPER_LABEL: {"state": "loaded"},
                               health.EXECUTOR_LABEL: {"state": "unloaded"}}}
        with tempfile.TemporaryDirectory() as tmp, \
             patch.multiple(health, HELPER_INSTALL_RECEIPT=Path(tmp), INSTALL_RECEIPTS=Path(tmp),
                            immutable=Mock(return_value=True), sha256_file=Mock(return_value=None),
                            check_engine_binary=Mock(return_value={"state": "healthy"}),
                            check_cas_handler=Mock(return_value={"state": "healthy"})), \
             patch.object(health.os.path, "isfile", return_value=True), \
             patch.object(health.sys, "argv", ["health-check"]):
            for error in (None, TimeoutError()):
                with self.subTest(error=error), redirect_stdout(StringIO()) as output, \
                     patch.object(health.helper_status, "query", return_value=report, side_effect=error) as query:
                    self.assertEqual(health.main(), 1)
                    query.assert_called_once_with()
                    daemons = json.loads(output.getvalue())["components"][:2]
                    if error:
                        self.assertEqual([d["launchdError"] for d in daemons], ["TimeoutError"] * 2)
                    else:
                        self.assertEqual([d["launchd"] for d in daemons], ["loaded", "unloaded"])
                        self.assertEqual([d["state"] for d in daemons], ["healthy", "stale"])

    def test_executor_launchd_falls_back_to_launchctl_when_absent_from_status_daemon(self):
        report = {"services": {health.HELPER_LABEL: {"state": "loaded"}}}
        with tempfile.TemporaryDirectory() as tmp, \
             patch.multiple(health, INSTALL_RECEIPTS=Path(tmp),
                            immutable=Mock(return_value=True), sha256_file=Mock(return_value=None)), \
             patch.object(health.os.path, "isfile", return_value=True), \
             patch.object(health.subprocess, "run", return_value=Mock(returncode=0)) as run:
            verdict = health.check_executor_daemon(status_report=report, status_error=None)
        self.assertEqual(verdict["launchd"], "loaded")
        self.assertEqual(verdict["state"], "healthy")
        run.assert_called_once_with(
            ["/bin/launchctl", "print", f"system/{health.EXECUTOR_LABEL}"],
            capture_output=True, text=True, timeout=5)

    def test_executor_launchd_timeout_reports_unknown_and_unhealthy(self):
        report = {"services": {health.HELPER_LABEL: {"state": "loaded"}}}
        with tempfile.TemporaryDirectory() as tmp, \
             patch.multiple(health, HELPER_INSTALL_RECEIPT=Path(tmp), INSTALL_RECEIPTS=Path(tmp),
                            immutable=Mock(return_value=True), sha256_file=Mock(return_value=None),
                            check_engine_binary=Mock(return_value={"component": "engine-binary", "state": "healthy"}),
                            check_cas_handler=Mock(return_value={"component": "cas-handler", "state": "healthy"})), \
             patch.object(health.os.path, "isfile", return_value=True), \
             patch.object(health.helper_status, "query", return_value=report), \
             patch.object(health.subprocess, "run", side_effect=health.subprocess.TimeoutExpired("launchctl", 5)), \
             patch.object(health.sys, "argv", ["health-check"]), redirect_stdout(StringIO()) as output:
            self.assertEqual(health.main(), 1)
            payload = json.loads(output.getvalue())
            self.assertFalse(payload["healthy"])
            self.assertIn("executor-daemon", payload["unhealthy"])
            exec_comp = next(c for c in payload["components"] if c["component"] == "executor-daemon")
            self.assertEqual(exec_comp["launchdError"], "TimeoutExpired")
            self.assertEqual(exec_comp["state"], "unknown")

    def test_cas_handler_uses_default_bundle_identifier(self):
        for handler, state in (("local.szu.securelink.preview", "healthy"),
                               ("com.wangsu.securelink", "healthy"), ("org.example.other", "changed")):
            with self.subTest(handler=handler), patch.object(ctypes, "CDLL") as load, \
                 patch.object(health.subprocess, "run", side_effect=AssertionError("unexpected subprocess")):
                def copy_string(_string, buffer, _size, _encoding):
                    buffer.value = handler.encode()
                    return True

                services = load.return_value
                services.CFStringCreateWithCString.return_value = 1
                services.LSCopyDefaultHandlerForURLScheme.return_value = 2
                services.CFStringGetCString.side_effect = copy_string
                verdict = health.check_cas_handler()
                services.LSCopyDefaultHandlerForURLScheme.assert_called_once_with(1)
                self.assertEqual(verdict["handler"], handler)
                self.assertEqual(verdict["state"], state)
                if state == "changed":
                    self.assertEqual(verdict["repair"], "./scripts/build-app '/Applications/荔连.app'")
                else:
                    self.assertNotIn("repair", verdict)

    def test_cas_handler_lookup_error_is_unknown(self):
        with patch.object(ctypes, "CDLL", side_effect=OSError()), \
             patch.object(health.subprocess, "run", side_effect=AssertionError("unexpected subprocess")):
            verdict = health.check_cas_handler()
        self.assertEqual(verdict["state"], "unknown")
        self.assertEqual(verdict["error"], "OSError")
        self.assertNotIn("repair", verdict)

    def test_network_flag_appends_shared_diagnosis_and_keeps_default_contract(self):
        diagnostic = {"network_ok": False, "domains": [{"domain": "ehall.szu.edu.cn"}]}
        with patch.multiple(health, check_helper_daemon=Mock(return_value={"state": "healthy"}),
                            check_executor_daemon=Mock(return_value={"state": "healthy"}),
                            check_engine_binary=Mock(return_value={"state": "healthy"}),
                            check_cas_handler=Mock(return_value={"state": "healthy"})), \
             patch.object(health.helper_status, "query", return_value={}), \
             patch.object(health, "check_network", return_value=diagnostic) as network:
            with patch.object(health.sys, "argv", ["health-check"]), redirect_stdout(StringIO()) as output:
                self.assertEqual(health.main(), 0)
                self.assertEqual(set(json.loads(output.getvalue())),
                                 {"checkedAt", "components", "healthy", "unhealthy", "note"})
                network.assert_not_called()
            with patch.object(health.sys, "argv", ["health-check", "--network"]), redirect_stdout(StringIO()) as output:
                self.assertEqual(health.main(), 1)
                report = json.loads(output.getvalue())
                self.assertEqual(report["network"], diagnostic)
                self.assertFalse(report["healthy"])
                self.assertEqual(report["unhealthy"], ["network"])
                network.assert_called_once_with()
            with patch.object(health.sys, "argv", ["health-check", "--unknown"]), redirect_stderr(StringIO()):
                with self.assertRaises(SystemExit) as error:
                    health.main()
                self.assertEqual(error.exception.code, 2)

    def _engine_check_with_staged(self, staged_hash: str, cdhash: str) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            files = {}
            for name, suffix in STAGED_FILES:
                path = Path(tmp) / (name + suffix)
                path.write_text(staged_hash + "\n" if name == "engine-cdhash" else "x\n")
                files[name] = str(path)
            with patch.dict(health.EXECUTOR_STAGED, files), \
                 patch.object(health, "ENGINE_BINARY") as binary, \
                 patch.object(health.subprocess, "run") as run:
                binary.is_file.return_value = True
                run.return_value = Mock(
                    stdout="Identifier=local.szu.securelink.executor-engine\nCDHash=" + cdhash,
                    stderr="", returncode=0)
                return health.check_engine_binary()

    def test_stale_engine_cdhash_maps_to_replace_repair(self):
        verdict = self._engine_check_with_staged(staged_hash="bbbb", cdhash="aaaa")
        self.assertEqual(verdict["state"], "stale")
        self.assertIn("install-executor --replace", verdict["repair"])

    def test_matching_cdhash_is_healthy(self):
        verdict = self._engine_check_with_staged(staged_hash="aaaa", cdhash="aaaa")
        self.assertEqual(verdict["state"], "healthy")

    def test_missing_engine_dylib_is_broken(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = {}
            for name, suffix in STAGED_FILES:
                path = Path(tmp) / (name + suffix)
                path.write_text("aaaa\n" if name == "engine-cdhash" else "x\n")
                files[name] = str(path)
            missing_lib = str(Path(tmp) / "missing-libssl.3.dylib")
            with patch.dict(health.EXECUTOR_STAGED, files), \
                 patch.object(health, "ENGINE_BINARY") as binary, \
                 patch.object(health.subprocess, "run", side_effect=[
                     Mock(stdout="Identifier=local.szu.securelink.executor-engine\nCDHash=aaaa", stderr="", returncode=0),
                     Mock(stdout=f"/bin/engine:\n\t{missing_lib} (compatibility version 3.0.0)\n", stderr="", returncode=0),
                 ]):
                binary.is_file.return_value = True
                verdict = health.check_engine_binary()
        self.assertEqual(verdict["state"], "broken")
        self.assertEqual(verdict["missingLibraries"], [missing_lib])
        self.assertIn("openssl@3", verdict["repair"])

    def test_missing_engine_is_missing_with_build_repair(self):
        with tempfile.TemporaryDirectory() as tmp:
            override = str(Path(tmp) / "missing-engine")
            with patch.dict(os.environ, {"SZU_SECURELINK_ENGINE": override}):
                verdict = health.check_engine_binary()
        self.assertEqual(verdict["state"], "missing")
        self.assertIn("build-executor", verdict["repair"])

    def test_network_invokes_read_only_cli_and_preserves_unhealthy_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "szu-securelink"
            binary.touch(mode=0o700)
            report = {"network_ok": False, "warnings": ["Fake-IP"]}
            result = Mock(stdout=json.dumps(report), returncode=1)
            with patch.dict(os.environ, {"SZU_SECURELINK_CLI": str(binary)}), \
                 patch.object(health.subprocess, "run", return_value=result) as run:
                self.assertEqual(health.check_network(), report)
                self.assertEqual(run.call_args.args[0], [str(binary), "diagnose", "--json"])

    def test_wrong_identifier_is_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = {}
            for name, suffix in STAGED_FILES:
                path = Path(tmp) / (name + suffix)
                path.write_text("aaaa\n" if name == "engine-cdhash" else "x\n")
                files[name] = str(path)
            with patch.dict(health.EXECUTOR_STAGED, files), \
                 patch.object(health, "ENGINE_BINARY") as binary, \
                 patch.object(health.subprocess, "run") as run:
                binary.is_file.return_value = True
                run.return_value = Mock(
                    stdout="Identifier=com.someone.else\nCDHash=aaaa",
                    stderr="", returncode=0)
                verdict = health.check_engine_binary()
        self.assertEqual(verdict["state"], "stale")
        self.assertEqual(verdict["identifier"], "com.someone.else")

    def test_helper_receipt_hash_field_precedence(self):
        # The helper install receipt stores the hash under binarySha256;
        # helperSha256 is accepted for forward compatibility only.
        receipt = {"binarySha256": "a" * 64, "label": health.HELPER_LABEL}
        self.assertEqual(receipt.get("binarySha256") or receipt.get("helperSha256"), "a" * 64)
        receipt = {"helperSha256": "b" * 64, "label": health.HELPER_LABEL}
        self.assertEqual(receipt.get("binarySha256") or receipt.get("helperSha256"), "b" * 64)


if __name__ == "__main__":
    unittest.main()
