#!/usr/bin/env python3
"""
Unit tests for BLNCS configuration system
Tests configuration loading, caching, and validation
"""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from blncs.core.config import (
    ConfigManager,
    ConfigurationError,
    LightningConfig,
    get_config,
    reset_config,
)


class TestConfigManager(unittest.TestCase):
    """Test ConfigManager functionality"""

    def setUp(self):
        """Set up test environment"""
        self.temp_dir = tempfile.mkdtemp()
        self.config_path = Path(self.temp_dir) / "test_config.json"

        # Create test config
        self.test_config = {
            "version": "2.0.0",
            "environment": "test",
            "lightning": {
                "network": "testnet",
                "host": "localhost",
                "port": 10009,
                "mock_mode": True,
            },
            "database": {"url": "sqlite:///test.db"},
            "api": {"port": 3000, "enabled": True},
        }

        with open(self.config_path, "w") as f:
            json.dump(self.test_config, f, indent=2)

    def tearDown(self):
        """Clean up test environment"""
        reset_config()
        # Clean up temp files
        if self.config_path.exists():
            self.config_path.unlink()
        if Path(self.temp_dir).exists():
            import shutil

            shutil.rmtree(self.temp_dir)

    def test_config_loading(self):
        """Test basic configuration loading"""
        config = ConfigManager(config_path=str(self.config_path))

        self.assertEqual(config.environment, "test")
        self.assertEqual(config.lightning.network, "testnet")
        self.assertEqual(config.api.port, 3000)
        self.assertTrue(config.api.enabled)

    def test_config_get_method(self):
        """Test configuration get method"""
        config = ConfigManager(config_path=str(self.config_path))

        # Test existing values
        self.assertEqual(config.get("lightning.network"), "testnet")
        self.assertEqual(config.get("api.port"), 3000)
        self.assertTrue(config.get("api.enabled"))

        # Test nested access
        self.assertEqual(config.get("lightning.host"), "localhost")
        self.assertEqual(config.get("database.url"), "sqlite:///test.db")

        # Test default values
        self.assertEqual(config.get("nonexistent.key", "default"), "default")
        self.assertIsNone(config.get("nonexistent.key"))

    def test_config_set_method(self):
        """Test configuration set method"""
        config = ConfigManager(config_path=str(self.config_path))

        # Set a new value
        config.set("api.port", 8080)
        self.assertEqual(config.get("api.port"), 8080)

        # Set nested value
        config.set("lightning.host", "test.example.com")
        self.assertEqual(config.get("lightning.host"), "test.example.com")

    def test_config_caching(self):
        """Test configuration caching functionality"""
        config = ConfigManager(config_path=str(self.config_path))

        # First access should create cache
        value1 = config.get("lightning.network")
        self.assertIsNotNone(config._config_cache)
        self.assertIsNotNone(config._cache_hash)

        # Second access should use cache
        value2 = config.get("lightning.network")
        self.assertEqual(value1, value2)

        # Cache should be valid
        self.assertTrue(config._is_cache_valid())

    def test_config_cache_invalidation(self):
        """Test cache invalidation on configuration changes"""
        config = ConfigManager(config_path=str(self.config_path))

        # Access to create cache
        config.get("lightning.network")
        self.assertIsNotNone(config._config_cache)

        # Setting value should invalidate cache
        config.set("lightning.network", "mainnet")
        self.assertIsNone(config._config_cache)

        # Next access should recreate cache
        value = config.get("lightning.network")
        self.assertEqual(value, "mainnet")
        self.assertIsNotNone(config._config_cache)

    def test_config_validation(self):
        """Test configuration validation"""
        config = ConfigManager(config_path=str(self.config_path))

        # Valid configuration should not raise
        try:
            config._validate_config()
        except Exception as e:
            self.fail(f"Valid configuration raised exception: {e}")

        # Test invalid network
        config.lightning.network = "invalid"
        with self.assertRaises(Exception):
            config._validate_config()

    def test_config_to_dict(self):
        """Test configuration serialization to dict"""
        config = ConfigManager(config_path=str(self.config_path))
        config_dict = config.to_dict()

        self.assertIsInstance(config_dict, dict)
        self.assertIn("version", config_dict)
        self.assertIn("environment", config_dict)
        self.assertIn("lightning", config_dict)
        self.assertIn("api", config_dict)

        # Check specific values
        self.assertEqual(config_dict["environment"], "test")
        self.assertEqual(config_dict["lightning"]["network"], "testnet")

    def test_config_backup_restore(self):
        """Test configuration backup and restore"""
        config = ConfigManager(config_path=str(self.config_path))

        # Modify config
        config.set("api.port", 9999)

        # Create backup
        backup_path = config.create_backup()
        self.assertTrue(Path(backup_path).exists())

        # Modify config again
        config.set("api.port", 8888)
        self.assertEqual(config.get("api.port"), 8888)

        # Restore from backup
        config.restore_from_backup(backup_path)
        self.assertEqual(config.get("api.port"), 9999)

        # Clean up
        Path(backup_path).unlink()

    def test_invalid_backup_is_rejected_without_replacing_active_config(self):
        """A structurally invalid backup must not clobber the active config."""
        config = ConfigManager(config_path=str(self.config_path))
        original_bytes = self.config_path.read_bytes()
        invalid_backup = Path(self.temp_dir) / "invalid.backup"
        invalid_backup.write_text(json.dumps(["not", "a", "config"]))

        with self.assertRaises(ConfigurationError):
            config.restore_from_backup(str(invalid_backup))

        self.assertEqual(self.config_path.read_bytes(), original_bytes)
        self.assertEqual(config.get("api.port"), 3000)

    def test_config_environment_variables(self):
        """Test environment variable overrides"""
        with patch.dict(
            os.environ, {"BLNCS_API_PORT": "9000", "BLNCS_LIGHTNING_NETWORK": "mainnet"}
        ):
            config = ConfigManager(config_path=str(self.config_path))

            # Should use environment overrides
            self.assertEqual(config.api.port, 9000)
            self.assertEqual(config.lightning.network, "mainnet")

    def test_config_environment_variables_underscore_fields(self):
        """Env overrides must reach fields whose names contain underscores

        Regression: BLNCS_SECURITY_JWT_SECRET / BLNCS_SECURITY_TRUSTED_HOSTS
        (the variables documented for production) used to be rewritten to
        security.jwt.secret / security.trusted.hosts and silently dropped.
        """
        with patch.dict(
            os.environ,
            {
                "BLNCS_SECURITY_JWT_SECRET": "env-secret",
                "BLNCS_SECURITY_TRUSTED_HOSTS": '["example.com"]',
            },
        ):
            config = ConfigManager(config_path=str(self.config_path))

            self.assertEqual(config.security.jwt_secret, "env-secret")
            self.assertEqual(config.security.trusted_hosts, ["example.com"])

    def test_config_file_watching(self):
        """Test configuration file watching (basic test)"""
        config = ConfigManager(
            config_path=str(self.config_path),
            enable_file_watching=False,  # Disable for test
        )

        # Should not have watchers when disabled
        self.assertEqual(len(config._file_watchers), 0)

    def test_get_config_singleton(self):
        """Test get_config singleton behavior"""
        # Reset any existing config
        reset_config()

        config1 = get_config()
        config2 = get_config()

        # Should be the same instance
        self.assertIs(config1, config2)


class TestConfigValidation(unittest.TestCase):
    """Test configuration validation"""

    def setUp(self):
        """Set up test environment"""
        self.temp_dir = tempfile.mkdtemp()
        self.config_path = Path(self.temp_dir) / "test_config.json"

    def tearDown(self):
        """Clean up test environment"""
        reset_config()
        if self.config_path.exists():
            self.config_path.unlink()
        if Path(self.temp_dir).exists():
            import shutil

            shutil.rmtree(self.temp_dir)

    def test_config_integrity_check(self):
        """Test configuration integrity validation"""
        # Create valid config
        config_data = {
            "version": "2.0.0",
            "environment": "test",
            "lightning": {"network": "testnet", "host": "localhost", "port": 10009},
            "api": {"enabled": True, "port": 3000},
        }

        with open(self.config_path, "w") as f:
            json.dump(config_data, f)

        config = ConfigManager(config_path=str(self.config_path))
        result = config.validate_configuration_integrity()

        self.assertTrue(result["valid"])
        self.assertTrue(result["checks"]["parseable"])
        self.assertTrue(result["checks"]["has_version"])

    def test_top_level_list_config_is_rejected_with_reason(self):
        """A syntax-valid top-level array must not become an AttributeError"""
        with open(self.config_path, "w") as f:
            json.dump([], f)

        config = ConfigManager(config_path=str(self.config_path), environment="test")

        self.assertIsNotNone(config._load_error)
        self.assertIn("Configuration root must be an object", config._load_error)
        self.assertIn("got list", config._load_error)
        self.assertEqual(config.lightning.network, LightningConfig().network)

        result = config.validate_configuration_integrity()
        self.assertFalse(result["valid"])
        self.assertFalse(result["checks"]["structure_valid"])
        self.assertTrue(
            any("Configuration root must be an object" in e for e in result["errors"])
        )

    def test_list_valued_section_is_rejected_with_reason(self):
        """A list-valued section must not reach dataclass .items() updates"""
        config_data = {
            "version": "2.0.0",
            "environment": "test",
            "lightning": ["not", "an", "object"],
        }

        with open(self.config_path, "w") as f:
            json.dump(config_data, f)

        config = ConfigManager(config_path=str(self.config_path), environment="test")

        self.assertIsNotNone(config._load_error)
        self.assertIn("Configuration section 'lightning'", config._load_error)
        self.assertIn("got list", config._load_error)
        self.assertEqual(config.lightning.network, LightningConfig().network)

        result = config.validate_configuration_integrity()
        self.assertFalse(result["valid"])
        self.assertFalse(result["checks"]["structure_valid"])
        self.assertTrue(
            any("Configuration section 'lightning'" in e for e in result["errors"])
        )

    def test_import_rejects_list_valued_section_with_reason(self):
        """Imported data must use the same structural validation as loaded files"""
        config_data = {
            "version": "2.0.0",
            "environment": "test",
            "lightning": {"network": "testnet", "host": "localhost", "port": 10009},
            "api": {"enabled": True, "port": 3000},
        }

        with open(self.config_path, "w") as f:
            json.dump(config_data, f)

        config = ConfigManager(config_path=str(self.config_path), environment="test")

        with self.assertRaises(ConfigurationError) as raised:
            config.import_configuration({"lightning": ["not", "object"]})

        message = str(raised.exception)
        self.assertIn("Configuration section 'lightning'", message)
        self.assertIn("must be an object (dict)", message)
        self.assertIn("got list", message)
        self.assertNotIn("'list' object has no attribute 'items'", message)
        self.assertEqual(config.lightning.network, "testnet")
        self.assertIsInstance(config._raw_config["lightning"], dict)

    def test_import_configuration_updates_and_saves_valid_data(self):
        """A structurally valid import keeps the existing update-and-save behavior"""
        config_data = {
            "version": "2.0.0",
            "environment": "test",
            "lightning": {"network": "testnet", "host": "localhost", "port": 10009},
            "api": {"enabled": True, "port": 3000},
        }

        with open(self.config_path, "w") as f:
            json.dump(config_data, f)

        config = ConfigManager(config_path=str(self.config_path), environment="test")
        imported = {
            "version": "2.0.0",
            "environment": "test",
            "lightning": {
                "network": "regtest",
                "host": "imported.example",
                "port": 10010,
            },
            "api": {"enabled": True, "port": 3100},
        }

        config.import_configuration(imported)

        self.assertEqual(config.lightning.network, "regtest")
        self.assertEqual(config.lightning.host, "imported.example")
        self.assertEqual(config.lightning.port, 10010)
        self.assertEqual(config.api.port, 3100)

        with open(self.config_path) as f:
            saved = json.load(f)
        self.assertEqual(saved["lightning"]["network"], "regtest")
        self.assertEqual(saved["api"]["port"], 3100)

    def test_json_file_rejects_nonfinite_float_with_path_and_reason(self):
        """JSON NaN must be rejected at the loading boundary, not accepted"""
        config_data = {
            "version": "2.0.0",
            "environment": "test",
            "lightning": {"network": "testnet", "host": "localhost", "port": 10009},
            "api": {"enabled": True, "port": 3000},
            "security": {"rate_limit": float("nan")},
        }

        with open(self.config_path, "w") as f:
            json.dump(config_data, f)

        config = ConfigManager(config_path=str(self.config_path), environment="test")

        self.assertIsNotNone(config._load_error)
        self.assertIn("security.rate_limit", config._load_error)
        self.assertIn("must be a finite number", config._load_error)
        self.assertIn("got nan", config._load_error)
        self.assertEqual(config.security.rate_limit, 100)

        result = config.validate_configuration_integrity()
        self.assertFalse(result["valid"])
        self.assertFalse(result["checks"]["structure_valid"])
        self.assertTrue(any("security.rate_limit" in e for e in result["errors"]))
        self.assertTrue(any("must be a finite number" in e for e in result["errors"]))

    def test_yaml_file_rejects_nonfinite_float_in_nested_list(self):
        """YAML infinity must be rejected wherever it appears in config data"""
        self.config_path = self.config_path.with_suffix(".yaml")
        self.config_path.write_text(
            "version: '2.0.0'\n"
            "environment: test\n"
            "lightning:\n"
            "  network: testnet\n"
            "  host: localhost\n"
            "  port: 10009\n"
            "api:\n"
            "  enabled: true\n"
            "  port: 3000\n"
            "custom:\n"
            "  nested:\n"
            "    - limit: -.inf\n"
        )

        config = ConfigManager(config_path=str(self.config_path), environment="test")

        self.assertIsNotNone(config._load_error)
        self.assertIn("custom.nested[0].limit", config._load_error)
        self.assertIn("must be a finite number", config._load_error)
        self.assertIn("got -inf", config._load_error)

    def test_yaml_file_rejects_nonfinite_float_in_set(self):
        """YAML set values must not bypass the finite-number scan"""
        self.config_path = self.config_path.with_suffix(".yaml")
        self.config_path.write_text(
            "version: '2.0.0'\n"
            "environment: test\n"
            "lightning:\n"
            "  network: testnet\n"
            "  host: localhost\n"
            "  port: 10009\n"
            "api:\n"
            "  enabled: true\n"
            "  port: 3000\n"
            "custom: !!set\n"
            "  ? .inf\n"
        )

        config = ConfigManager(config_path=str(self.config_path), environment="test")

        self.assertIsNotNone(config._load_error)
        self.assertIn("custom.<set-element>", config._load_error)
        self.assertIn("must be a finite number", config._load_error)
        self.assertIn("got inf", config._load_error)

    def test_import_rejects_nonfinite_float_before_replacing_state(self):
        """Imported non-finite values must not reach dataclasses or the saved file"""
        config_data = {
            "version": "2.0.0",
            "environment": "test",
            "lightning": {"network": "testnet", "host": "localhost", "port": 10009},
            "api": {"enabled": True, "port": 3000},
            "security": {"rate_limit": 100},
        }

        with open(self.config_path, "w") as f:
            json.dump(config_data, f)

        config = ConfigManager(config_path=str(self.config_path), environment="test")
        imported = {
            "version": "2.0.0",
            "environment": "test",
            "lightning": {
                "network": "regtest",
                "host": "imported.example",
                "port": 10010,
            },
            "api": {"enabled": True, "port": 3100},
            "security": {"rate_limit": float("inf")},
        }

        with self.assertRaises(ConfigurationError) as raised:
            config.import_configuration(imported)

        message = str(raised.exception)
        self.assertIn("security.rate_limit", message)
        self.assertIn("must be a finite number", message)
        self.assertIn("got inf", message)
        self.assertEqual(config.lightning.network, "testnet")
        self.assertEqual(config.api.port, 3000)
        self.assertEqual(config.security.rate_limit, 100)

        with open(self.config_path) as f:
            saved = json.load(f)
        self.assertEqual(saved["lightning"]["network"], "testnet")
        self.assertEqual(saved["security"]["rate_limit"], 100)

    def test_import_rejects_nonfinite_float_inside_tuple(self):
        """Direct dictionary imports must not hide non-finite values in tuples"""
        config_data = {
            "version": "2.0.0",
            "environment": "test",
            "lightning": {"network": "testnet", "host": "localhost", "port": 10009},
            "api": {"enabled": True, "port": 3000},
        }

        with open(self.config_path, "w") as f:
            json.dump(config_data, f)

        config = ConfigManager(config_path=str(self.config_path), environment="test")

        with self.assertRaises(ConfigurationError) as raised:
            config.import_configuration({"custom": {"items": (float("nan"),)}})

        message = str(raised.exception)
        self.assertIn("custom.items[0]", message)
        self.assertIn("must be a finite number", message)
        self.assertIn("got nan", message)
        self.assertNotIn("custom", config._raw_config)

    def test_import_yaml_string_rejects_nonfinite_float(self):
        """The import parser must use the same finite-number validation as files"""
        config_data = {
            "version": "2.0.0",
            "environment": "test",
            "lightning": {"network": "testnet", "host": "localhost", "port": 10009},
            "api": {"enabled": True, "port": 3000},
        }

        with open(self.config_path, "w") as f:
            json.dump(config_data, f)

        config = ConfigManager(config_path=str(self.config_path), environment="test")

        with self.assertRaises(ConfigurationError) as raised:
            config.import_configuration(
                "version: '2.0.0'\n"
                "environment: test\n"
                "cache:\n"
                "  ttl: .nan\n",
                format_type="yaml",
            )

        message = str(raised.exception)
        self.assertIn("cache.ttl", message)
        self.assertIn("must be a finite number", message)
        self.assertIn("got nan", message)

    def test_environment_override_rejects_nonfinite_float_with_reason(self):
        """Environment overrides must not bypass the finite-number boundary"""
        config_data = {
            "version": "2.0.0",
            "environment": "test",
            "lightning": {"network": "testnet", "host": "localhost", "port": 10009},
            "api": {"enabled": True, "port": 3000},
        }

        with open(self.config_path, "w") as f:
            json.dump(config_data, f)

        with patch.dict(os.environ, {"BLNCS_SECURITY_RATE_LIMIT": "nan"}):
            with self.assertRaises(ConfigurationError) as raised:
                ConfigManager(config_path=str(self.config_path), environment="test")

        message = str(raised.exception)
        self.assertIn("security.rate_limit", message)
        self.assertIn("must be a finite number", message)
        self.assertIn("got nan", message)

    def test_set_rejects_nonfinite_float_before_mutating_state(self):
        """The public mutation path must use the same finite-number validation"""
        config_data = {
            "version": "2.0.0",
            "environment": "test",
            "lightning": {"network": "testnet", "host": "localhost", "port": 10009},
            "api": {"enabled": True, "port": 3000},
            "security": {"rate_limit": 100},
        }

        with open(self.config_path, "w") as f:
            json.dump(config_data, f)

        config = ConfigManager(config_path=str(self.config_path), environment="test")

        with self.assertRaises(ConfigurationError) as raised:
            config.set("security.rate_limit", float("inf"))

        message = str(raised.exception)
        self.assertIn("security.rate_limit", message)
        self.assertIn("must be a finite number", message)
        self.assertIn("got inf", message)
        self.assertEqual(config.security.rate_limit, 100)
        self.assertEqual(config.get("security.rate_limit"), 100)

    def test_finite_floats_in_config_data_remain_accepted(self):
        """Finite values must not be replaced or rejected by the new boundary check"""
        config_data = {
            "version": "2.0.0",
            "environment": "test",
            "lightning": {"network": "testnet", "host": "localhost", "port": 10009},
            "api": {"enabled": True, "port": 3000},
            "custom": {"threshold": 0.25, "nested": [{"limit": 1.5}]},
        }

        with open(self.config_path, "w") as f:
            json.dump(config_data, f)

        config = ConfigManager(config_path=str(self.config_path), environment="test")

        self.assertIsNone(config._load_error)
        self.assertEqual(config._raw_config["custom"]["threshold"], 0.25)
        self.assertEqual(config._raw_config["custom"]["nested"][0]["limit"], 1.5)

    def test_deeply_nested_config_is_rejected_before_recursive_processing(self):
        """Deep input must be rejected by depth validation, not RecursionError"""
        nested = {}
        current = nested
        for _ in range(150):
            current["x"] = {}
            current = current["x"]
        current["x"] = "end"

        config_data = {
            "version": "2.0.0",
            "environment": "test",
            "lightning": {"network": "testnet"},
            "deep": nested,
        }

        with open(self.config_path, "w") as f:
            json.dump(config_data, f)

        config = ConfigManager(config_path=str(self.config_path), environment="test")

        self.assertIsNotNone(config._load_error)
        self.assertIn("maximum supported depth", config._load_error)
        self.assertEqual(config.lightning.network, "testnet")

        result = config.validate_configuration_integrity()
        self.assertFalse(result["valid"])
        self.assertFalse(result["checks"]["structure_valid"])
        self.assertTrue(
            any("maximum supported depth" in e for e in result["errors"])
        )

    def test_circular_yaml_config_is_rejected_with_reason(self):
        """YAML aliases must not send recursive processing into a cycle"""
        self.config_path = self.config_path.with_suffix(".yaml")
        self.config_path.write_text(
            "version: '2.0.0'\n"
            "environment: test\n"
            "lightning: &lightning\n"
            "  network: testnet\n"
            "  self: *lightning\n"
        )

        config = ConfigManager(config_path=str(self.config_path), environment="test")

        self.assertIsNotNone(config._load_error)
        self.assertIn("circular reference", config._load_error)

    def test_invalid_config_file(self):
        """Test handling of invalid config file"""
        # Create invalid JSON
        with open(self.config_path, "w") as f:
            f.write("invalid json content {")

        config = ConfigManager(config_path=str(self.config_path))
        result = config.validate_configuration_integrity()

        self.assertFalse(result["valid"])
        self.assertFalse(result["checks"]["parseable"])


class TestConfigManagerFirstRun(unittest.TestCase):
    """First-run behaviour: no configuration file exists anywhere yet.

    Regression coverage for the container first-start crash: path
    detection creates the default config file from the section
    dataclasses, so constructing a ConfigManager in an empty directory
    must succeed and yield the built-in defaults.
    """

    def setUp(self):
        """Run inside an empty directory (no config file anywhere)."""
        self.temp_dir = tempfile.mkdtemp()
        self._prev_cwd = os.getcwd()
        os.chdir(self.temp_dir)

    def tearDown(self):
        """Restore the working directory and clean up."""
        reset_config()
        os.chdir(self._prev_cwd)
        if Path(self.temp_dir).exists():
            import shutil

            shutil.rmtree(self.temp_dir)

    def test_constructs_with_defaults_when_no_config_file_exists(self):
        """ConfigManager() must not raise on the first-run path"""
        config = ConfigManager(environment="test")

        # All sections are present with their default values
        self.assertEqual(config.lightning.network, LightningConfig().network)
        self.assertEqual(config.lightning.host, LightningConfig().host)
        self.assertEqual(config.lightning.port, LightningConfig().port)
        self.assertIsNotNone(config.database)
        self.assertIsNotNone(config.cache)
        self.assertIsNotNone(config.security)
        self.assertIsNotNone(config.api)
        self.assertIsNotNone(config.logging)
        self.assertIsNotNone(config.performance)

    def test_default_config_file_is_created_with_all_sections(self):
        """The first run materializes a complete default config file"""
        config = ConfigManager(environment="test")

        created = Path(self.temp_dir) / "config" / "test.json"
        self.assertTrue(created.exists())
        self.assertEqual(Path(config.config_path), created.resolve())

        with open(created) as f:
            data = json.load(f)

        for section in (
            "lightning",
            "database",
            "cache",
            "security",
            "api",
            "logging",
            "performance",
        ):
            self.assertIn(section, data)

        # The written defaults are the dataclass defaults, unchanged
        from dataclasses import asdict

        self.assertEqual(data["lightning"], asdict(LightningConfig()))

    def test_production_first_run_with_env_supplied_secrets(self):
        """Production first run: defaults + documented env secrets must start

        Mirrors the container image (BLNCS_ENV=production, no config
        file): the default config is created on first run and the
        production validation passes with the secrets supplied through
        the documented environment variables.
        """
        with patch.dict(
            os.environ,
            {
                "BLNCS_SECURITY_JWT_SECRET": "test-secret",
                "BLNCS_SECURITY_TRUSTED_HOSTS": '["localhost"]',
            },
        ):
            config = ConfigManager(environment="production")

        self.assertEqual(config.environment, "production")
        self.assertEqual(config.security.jwt_secret, "test-secret")
        self.assertEqual(config.security.trusted_hosts, ["localhost"])
        self.assertTrue((Path(self.temp_dir) / "config" / "production.json").exists())


if __name__ == "__main__":
    unittest.main()
