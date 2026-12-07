"""Regression tests for the lightweight backup manager."""

import gzip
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


def test_uncompressed_directory_backup_restores_tar_archive_to_original_path(tmp_path):
    source = tmp_path / "data-directory"
    source.mkdir()
    nested = source / "nested"
    nested.mkdir()
    payload = nested / "important.txt"
    payload.write_text("important-data\n", encoding="utf-8")
    manager = LightweightBackupManager(str(tmp_path / "backups"))
    manager.compression_enabled = False

    info = manager.create_backup(str(source), backup_name="directory-backup")

    assert info is not None
    assert Path(info.path).suffix == ".tar"
    shutil.rmtree(source)

    assert manager.restore_backup(info.path, str(source))
    assert payload.read_text(encoding="utf-8") == "important-data\n"


def test_invalid_gzip_restore_does_not_clobber_existing_target(tmp_path):
    backup_file = tmp_path / "broken.gz"
    backup_file.write_bytes(b"not gzip data")
    target = tmp_path / "important.txt"
    target.write_text("original-important-data\n", encoding="utf-8")
    manager = LightweightBackupManager(str(tmp_path / "backups"))

    assert not manager.restore_backup(str(backup_file), str(target))

    assert target.read_text(encoding="utf-8") == "original-important-data\n"


def test_truncated_gzip_restore_does_not_clobber_existing_target(tmp_path):
    payload = gzip.compress(b"complete-payload\n")
    backup_file = tmp_path / "truncated.gz"
    backup_file.write_bytes(payload[:-8])
    target = tmp_path / "important.txt"
    target.write_text("original-important-data\n", encoding="utf-8")
    manager = LightweightBackupManager(str(tmp_path / "backups"))

    assert not manager.restore_backup(str(backup_file), str(target))

    assert target.read_text(encoding="utf-8") == "original-important-data\n"


def test_valid_gzip_restore_replaces_target_after_full_decompression(tmp_path):
    backup_file = tmp_path / "valid.gz"
    backup_file.write_bytes(gzip.compress(b"restored-payload\n"))
    target = tmp_path / "important.txt"
    target.write_text("old-data\n", encoding="utf-8")
    manager = LightweightBackupManager(str(tmp_path / "backups"))

    assert manager.restore_backup(str(backup_file), str(target))

    assert target.read_text(encoding="utf-8") == "restored-payload\n"
