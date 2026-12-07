#!/usr/bin/env python3
"""Fast tests for the install-time configuration helper."""

import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


MODULE_PATH = Path(__file__).with_name("configure.py")
SPEC = importlib.util.spec_from_file_location("beyla_configure", MODULE_PATH)
CONFIGURE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(CONFIGURE)
VALIDATOR_SPEC = importlib.util.spec_from_file_location(
    "beyla_validate", Path(__file__).with_name("validate-alloy.py")
)
VALIDATOR = importlib.util.module_from_spec(VALIDATOR_SPEC)
assert VALIDATOR_SPEC.loader is not None
VALIDATOR_SPEC.loader.exec_module(VALIDATOR)


def inputs(root: Path, mode: str = "sdk") -> dict[str, str]:
    return {
        "BEYLA_PACKAGE_ROOT": str(root),
        "BEYLA_SDK_MODE": mode,
        "BEYLA_SDK_SERVICES": "demo.service" if mode == "sdk" else "",
        "BEYLA_OPEN_PORTS": "18080",
        "GRAFANA_CLOUD_OTLP_ENDPOINT": "https://otlp.example/otlp",
        "GRAFANA_CLOUD_OTLP_TENANT_ID": "trace-tenant",
        "GRAFANA_CLOUD_OTLP_TOKEN": "trace-secret",
        "GRAFANA_CLOUD_METRICS_ENDPOINT": "https://metrics.example/api/v1/push",
        "GRAFANA_CLOUD_METRICS_TENANT_ID": "metrics-tenant",
        "GRAFANA_CLOUD_METRICS_TOKEN": "metrics-secret",
        "GRAFANA_CLOUD_PROFILES_ENDPOINT": "https://profiles.example/pyroscope",
        "GRAFANA_CLOUD_PROFILES_TENANT_ID": "profiles-tenant",
        "GRAFANA_CLOUD_PROFILES_TOKEN": "profiles-secret",
        "BEYLA_FLEET_ENABLED": "false",
    }


class ConfigureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        CONFIGURE.ROOT = self.root
        CONFIGURE.ETC = self.root / "etc/beyla"
        CONFIGURE.STATE = self.root / "var/lib/beyla"
        CONFIGURE.DROPINS = self.root / "etc/systemd/system"
        CONFIGURE.ETC.mkdir(mode=0o755, parents=True)
        (CONFIGURE.ETC / "config.alloy").write_text(
            MODULE_PATH.with_name("alloy-config.alloy").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        unit = self.root / "usr/lib/systemd/system/demo.service"
        unit.parent.mkdir(parents=True)
        unit.write_text("[Service]\nExecStart=/usr/bin/demo\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_empty_package_root_uses_absolute_installed_paths(self) -> None:
        with mock.patch.dict(os.environ, {"BEYLA_PACKAGE_ROOT": ""}, clear=True):
            self.assertEqual(CONFIGURE.package_root(), Path("/"))
            self.assertEqual(VALIDATOR.package_root(), Path("/"))

    def test_sdk_mode_writes_root_secrets_and_only_targeted_dropin(self) -> None:
        with mock.patch.dict(os.environ, inputs(self.root), clear=True):
            CONFIGURE.main()
        etc = CONFIGURE.ETC
        alloy_env = etc / "alloy.env"
        sdk_env = etc / "sdk.env"
        dropin = self.root / "etc/systemd/system/demo.service.d/90-beyla.conf"
        self.assertEqual(alloy_env.stat().st_mode & 0o777, 0o600)
        self.assertEqual(sdk_env.stat().st_mode & 0o777, 0o600)
        self.assertIn('CONFIG_FILE="' + str(etc / "config.alloy") + '"', alloy_env.read_text())
        self.assertIn("trace-secret", alloy_env.read_text())
        self.assertIn("http://127.0.0.1:14318", sdk_env.read_text())
        self.assertNotIn("trace-secret", sdk_env.read_text())
        self.assertNotIn("/etc/ld.so.preload", dropin.read_text())
        self.assertIn("LD_PRELOAD", sdk_env.read_text())
        self.assertIn("BEYLA_ENABLE_PROCESS_RESOURCE_DETECTOR=true", sdk_env.read_text())
        self.assertIn("traces = []", (etc / "config.alloy").read_text())
        self.assertTrue(dropin.exists())
        self.assertFalse((self.root / "etc/ld.so.preload").exists())

        # Re-running the install configurator is idempotent and preserves any
        # edits made to root-only credentials.
        original = alloy_env.read_text()
        alloy_env.write_text(original + "# retained local change\n")
        with mock.patch.dict(os.environ, inputs(self.root), clear=True):
            CONFIGURE.main()
        self.assertIn("# retained local change", alloy_env.read_text())

    def test_beyla_only_does_not_write_application_dropins(self) -> None:
        with mock.patch.dict(os.environ, inputs(self.root, mode="beyla-only"), clear=True):
            CONFIGURE.main()
        self.assertIn(
            "traces = [otelcol.exporter.otlphttp.cloud.input]",
            (CONFIGURE.ETC / "config.alloy").read_text(),
        )
        self.assertEqual((self.root / "var/lib/beyla/mode").read_text().strip(), "beyla-only")
        self.assertFalse((self.root / "etc/systemd/system/demo.service.d").exists())
        self.assertFalse((self.root / "etc/beyla/sdk.env").exists())

    def test_existing_sdk_environment_is_preserved(self) -> None:
        sdk_env = self.root / "etc/beyla/sdk.env"
        sdk_env.parent.mkdir(parents=True, exist_ok=True)
        sdk_env.write_text("BEYLA_ENABLE_PROCESS_RESOURCE_DETECTOR=false\nCUSTOM=value\n")
        with mock.patch.dict(os.environ, inputs(self.root), clear=True):
            CONFIGURE.main()
        self.assertEqual(
            "BEYLA_ENABLE_PROCESS_RESOURCE_DETECTOR=false\nCUSTOM=value\n",
            sdk_env.read_text(),
        )

    def test_upgrade_migration_adds_missing_setting_once_and_preserves_no_newline(self) -> None:
        sdk_env = CONFIGURE.ETC / "sdk.env"
        sdk_env.write_text("# operator comment\nCUSTOM=value")
        CONFIGURE.STATE.mkdir(parents=True)
        (CONFIGURE.STATE / "mode").write_text("sdk\n")
        CONFIGURE.migrate_sdk_process_detector()
        expected = "# operator comment\nCUSTOM=value\nBEYLA_ENABLE_PROCESS_RESOURCE_DETECTOR=true\n"
        self.assertEqual(expected, sdk_env.read_text())
        self.assertEqual(sdk_env.stat().st_mode & 0o777, 0o600)
        CONFIGURE.migrate_sdk_process_detector()
        self.assertEqual(expected, sdk_env.read_text())

    def test_upgrade_migration_preserves_explicit_false_and_empty(self) -> None:
        for value in ("false", ""):
            sdk_env = CONFIGURE.ETC / "sdk.env"
            original = f"# comment\nBEYLA_ENABLE_PROCESS_RESOURCE_DETECTOR={value}\nCUSTOM=yes\n"
            sdk_env.write_text(original)
            CONFIGURE.STATE.mkdir(parents=True, exist_ok=True)
            (CONFIGURE.STATE / "mode").write_text("sdk\n")
            CONFIGURE.migrate_sdk_process_detector()
            self.assertEqual(original, sdk_env.read_text())

    def test_upgrade_migration_ignores_comment_and_similar_name(self) -> None:
        sdk_env = CONFIGURE.ETC / "sdk.env"
        sdk_env.write_text("# BEYLA_ENABLE_PROCESS_RESOURCE_DETECTOR=false\nBEYLA_ENABLE_PROCESS_RESOURCE_DETECTOR_EXTRA=x\n")
        CONFIGURE.STATE.mkdir(parents=True)
        (CONFIGURE.STATE / "mode").write_text("sdk\n")
        CONFIGURE.migrate_sdk_process_detector()
        self.assertTrue(sdk_env.read_text().endswith("BEYLA_ENABLE_PROCESS_RESOURCE_DETECTOR=true\n"))

    def test_upgrade_migration_is_inert_outside_sdk_mode(self) -> None:
        sdk_env = CONFIGURE.ETC / "sdk.env"
        sdk_env.write_text("CUSTOM=value\n")
        CONFIGURE.STATE.mkdir(parents=True)
        (CONFIGURE.STATE / "mode").write_text("beyla-only\n")
        CONFIGURE.migrate_sdk_process_detector()
        self.assertEqual("CUSTOM=value\n", sdk_env.read_text())

    def test_upgrade_migration_does_not_match_inside_multiline_single_quote(self) -> None:
        sdk_env = CONFIGURE.ETC / "sdk.env"
        original = "CUSTOM='first line\nBEYLA_ENABLE_PROCESS_RESOURCE_DETECTOR=false\nlast line'\r\n"
        sdk_env.write_bytes(original.encode())
        CONFIGURE.STATE.mkdir(parents=True)
        (CONFIGURE.STATE / "mode").write_text("sdk\n")
        with mock.patch("sys.stderr"):
            CONFIGURE.migrate_sdk_process_detector()
        self.assertEqual(original.encode(), sdk_env.read_bytes())

    def test_upgrade_migration_preserves_crlf_and_ignores_literal_quote(self) -> None:
        sdk_env = CONFIGURE.ETC / "sdk.env"
        original = b'CUSTOM=an " interior quote\r\nOTHER=value\r\n'
        sdk_env.write_bytes(original)
        CONFIGURE.STATE.mkdir(parents=True)
        (CONFIGURE.STATE / "mode").write_text("sdk\n")
        CONFIGURE.migrate_sdk_process_detector()
        self.assertEqual(
            original + b"BEYLA_ENABLE_PROCESS_RESOURCE_DETECTOR=true\n",
            sdk_env.read_bytes(),
        )

    def test_upgrade_migration_skips_unquoted_continuation_safely(self) -> None:
        sdk_env = CONFIGURE.ETC / "sdk.env"
        original = "CUSTOM=continued\\\nBEYLA_ENABLE_PROCESS_RESOURCE_DETECTOR=false\n"
        sdk_env.write_text(original)
        CONFIGURE.STATE.mkdir(parents=True)
        (CONFIGURE.STATE / "mode").write_text("sdk\n")
        with mock.patch("sys.stderr"):
            CONFIGURE.migrate_sdk_process_detector()
        self.assertEqual(original, sdk_env.read_text())

    def test_fleet_is_absent_by_default(self) -> None:
        with mock.patch.dict(os.environ, inputs(self.root), clear=True):
            CONFIGURE.main()
        config = (CONFIGURE.ETC / "config.alloy").read_text()
        env = (CONFIGURE.ETC / "alloy.env").read_text()
        self.assertNotIn("remotecfg", config)
        self.assertNotIn("FLEET", env)

    def test_enabled_fleet_adds_root_block_and_root_only_inputs(self) -> None:
        env = inputs(self.root)
        env.update(
            {
                "BEYLA_FLEET_ENABLED": "true",
                "GRAFANA_CLOUD_FLEET_URL": "https://fleet.example/api/v1/remotecfg",
                # Opaque IDs are not parsed as URLs or constrained to a numeric tenant.
                "GRAFANA_CLOUD_FLEET_INSTANCE_ID": "opaque / instance:01",
            }
        )
        with mock.patch.dict(os.environ, env, clear=True):
            CONFIGURE.main()
        config = (CONFIGURE.ETC / "config.alloy").read_text()
        alloy_env = CONFIGURE.ETC / "alloy.env"
        self.assertIn("remotecfg {", config)
        self.assertIn('url = sys.env("GRAFANA_CLOUD_FLEET_URL")', config)
        self.assertIn('username = sys.env("GRAFANA_CLOUD_FLEET_INSTANCE_ID")', config)
        self.assertIn('password = sys.env("GRAFANA_CLOUD_OTLP_TOKEN")', config)
        self.assertNotIn('id = sys.env("GRAFANA_CLOUD_FLEET_INSTANCE_ID")', config)
        self.assertIn('GRAFANA_CLOUD_FLEET_URL="https://fleet.example/api/v1/remotecfg"', alloy_env.read_text())
        self.assertIn('GRAFANA_CLOUD_FLEET_INSTANCE_ID="opaque / instance:01"', alloy_env.read_text())
        self.assertEqual(alloy_env.stat().st_mode & 0o777, 0o600)

    def test_fleet_fields_are_required_only_when_enabled(self) -> None:
        for missing_name in ("GRAFANA_CLOUD_FLEET_URL", "GRAFANA_CLOUD_FLEET_INSTANCE_ID"):
            env = inputs(self.root)
            env["BEYLA_FLEET_ENABLED"] = "true"
            env["GRAFANA_CLOUD_FLEET_URL"] = "https://fleet.example/api/v1/remotecfg"
            env["GRAFANA_CLOUD_FLEET_INSTANCE_ID"] = "opaque-id"
            env.pop(missing_name)
            with mock.patch.dict(os.environ, env, clear=True):
                with self.assertRaisesRegex(ValueError, "missing or invalid"):
                    CONFIGURE.main()
            self.assertFalse((CONFIGURE.ETC / "alloy.env").exists())
            env[missing_name] = ""
            with mock.patch.dict(os.environ, env, clear=True):
                with self.assertRaisesRegex(ValueError, "missing or invalid"):
                    CONFIGURE.main()

    def test_fleet_injection_is_idempotent(self) -> None:
        env = inputs(self.root)
        env.update(
            {
                "BEYLA_FLEET_ENABLED": "true",
                "GRAFANA_CLOUD_FLEET_URL": "https://fleet.example/api/v1/remotecfg",
                "GRAFANA_CLOUD_FLEET_INSTANCE_ID": "opaque-id",
            }
        )
        with mock.patch.dict(os.environ, env, clear=True):
            CONFIGURE.main()
            CONFIGURE.configure_mode("sdk", fleet_enabled=True)
        config = (CONFIGURE.ETC / "config.alloy").read_text()
        self.assertEqual(config.count("remotecfg {"), 1)

    def test_enabled_to_disabled_rerun_preserves_install_time_fleet_state(self) -> None:
        enabled = inputs(self.root)
        enabled.update(
            {
                "BEYLA_FLEET_ENABLED": "true",
                "GRAFANA_CLOUD_FLEET_URL": "https://fleet.example/api/v1/remotecfg",
                "GRAFANA_CLOUD_FLEET_INSTANCE_ID": "opaque-id",
            }
        )
        with mock.patch.dict(os.environ, enabled, clear=True):
            CONFIGURE.main()
        config_path = CONFIGURE.ETC / "config.alloy"
        env_path = CONFIGURE.ETC / "alloy.env"
        config_before = config_path.read_text()
        env_before = env_path.read_text()

        disabled = inputs(self.root)
        disabled["BEYLA_FLEET_ENABLED"] = "false"
        # Even if debconf was changed after installation, the existing config
        # and matching root-only environment stay as the install-time choice.
        with mock.patch.dict(os.environ, disabled, clear=True):
            CONFIGURE.main()
        self.assertEqual(config_path.read_text(), config_before)
        self.assertEqual(env_path.read_text(), env_before)
        self.assertIn("remotecfg {", config_path.read_text())
        self.assertIn("GRAFANA_CLOUD_FLEET_URL=", env_path.read_text())

    def test_rerun_does_not_upgrade_disabled_fleet_state_from_ambient_values(self) -> None:
        disabled = inputs(self.root)
        with mock.patch.dict(os.environ, disabled, clear=True):
            CONFIGURE.main()
        config_path = CONFIGURE.ETC / "config.alloy"
        env_path = CONFIGURE.ETC / "alloy.env"
        config_before = config_path.read_text()
        env_before = env_path.read_text()
        rerun = inputs(self.root)
        rerun.update(
            {
                "BEYLA_FLEET_ENABLED": "true",
                "GRAFANA_CLOUD_FLEET_URL": "https://ambient.example/remotecfg",
                "GRAFANA_CLOUD_FLEET_INSTANCE_ID": "ambient-id",
            }
        )
        with mock.patch.dict(os.environ, rerun, clear=True):
            CONFIGURE.main()
        self.assertEqual(config_path.read_text(), config_before)
        self.assertEqual(env_path.read_text(), env_before)
        self.assertNotIn("remotecfg", config_path.read_text())
        self.assertNotIn("FLEET", env_path.read_text())

    def test_refuses_foreign_dropin_before_writing_credentials(self) -> None:
        foreign = self.root / "etc/systemd/system/demo.service.d/90-beyla.conf"
        foreign.parent.mkdir(parents=True)
        foreign.write_text("[Service]\nEnvironment=LD_PRELOAD=/other.so\n", encoding="utf-8")
        with mock.patch.dict(os.environ, inputs(self.root), clear=True):
            with self.assertRaisesRegex(ValueError, "refusing to overwrite"):
                CONFIGURE.main()
        self.assertFalse((self.root / "etc/beyla/alloy.env").exists())

    def test_refuses_invalid_unit_and_missing_service(self) -> None:
        for service in ("../../outside.service", "missing.service"):
            env = inputs(self.root)
            env["BEYLA_SDK_SERVICES"] = service
            with mock.patch.dict(os.environ, env, clear=True):
                with self.assertRaises(ValueError):
                    CONFIGURE.main()
        self.assertFalse((self.root / "etc/beyla/alloy.env").exists())

    def test_validator_reads_quoted_env_without_logging_credentials(self) -> None:
        envfile = self.root / "alloy.env"
        envfile.write_text('TOKEN="secret with spaces"\nQUOTE="say \\\"hi\\\""\n', encoding="utf-8")
        parsed = VALIDATOR.read_environment(envfile)
        self.assertEqual(parsed["TOKEN"], "secret with spaces")
        self.assertEqual(parsed["QUOTE"], 'say "hi"')


if __name__ == "__main__":
    unittest.main()
