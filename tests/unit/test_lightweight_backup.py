"""Regression tests for the lightweight backup manager."""

import shutil
from pathlib import Path

from blncs.utils.lightweight_backup import LightweightBackupManager


def test_create_backup_registers_and_lists_backup(tmp_path):
    source = tmp_path / "config.json"
    source.write_text('{"network": "testnet"}\n', encoding="utf-8")
    manager = LightweightBackupManager(str(tmp_path / "backups"))

    info = manager.create_backup(str(source), backup_name="config-backup")

    assert info is not None
    assert Path(info.path).exists()
    assert info.verify_integrity()
    assert [backup.path for backup in manager.list_backups()] == [info.path]


def test_directory_backup_restores_tar_archive_to_original_path(tmp_path):
    source = tmp_path / "data-directory"
    source.mkdir()
    payload = source / "important.txt"
    payload.write_text("important-data\n", encoding="utf-8")
    manager = LightweightBackupManager(str(tmp_path / "backups"))

    info = manager.create_backup(str(source), backup_name="directory-backup")

    assert info is not None
    shutil.rmtree(source)

    assert manager.restore_backup(info.path, str(source))
    assert payload.read_text(encoding="utf-8") == "important-data\n"
