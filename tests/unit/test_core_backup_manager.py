"""Regression tests for the core backup manager."""

import os
import random
import shutil
import tarfile
from pathlib import Path

import pytest

from blncs.core.backup_manager import BackupConfig, BackupManager
from blncs.core.exceptions import ValidationError


def test_backup_with_only_missing_sources_is_not_reported_successful(tmp_path):
    backup_dir = tmp_path / "backups"
    manager = BackupManager(str(backup_dir))

    result = manager.create_backup(
        BackupConfig(
            name="missing-source",
            source_paths=[str(tmp_path / "does-not-exist")],
            destination_path=str(tmp_path),
            compression="gzip",
        )
    )

    assert not result.success
    assert result.file_count == 0
    assert result.error_message is not None
    assert "No backup source paths exist" in result.error_message
    assert list(backup_dir.iterdir()) == []


def test_uncompressed_directory_backup_is_listed(tmp_path):
    source = tmp_path / "source-directory"
    source.mkdir()
    (source / "important.txt").write_text("important-data\n", encoding="utf-8")
    manager = BackupManager(str(tmp_path / "backups"))

    result = manager.create_backup(
        BackupConfig(
            name="uncompressed-roundtrip",
            source_paths=[str(source)],
            destination_path=str(tmp_path),
            compression="none",
        )
    )

    assert result.success, result.error_message
    backup_path = Path(result.backup_path)
    assert backup_path.is_dir()
    backups = manager.list_backups()
    assert [entry["path"] for entry in backups] == [str(backup_path)]
    assert backups[0]["type"] == "uncompressed"


def test_uncompressed_directory_backup_is_included_in_retention_cleanup(tmp_path):
    source = tmp_path / "source-directory"
    source.mkdir()
    (source / "important.txt").write_text("important-data\n", encoding="utf-8")
    manager = BackupManager(str(tmp_path / "backups"))
    result = manager.create_backup(
        BackupConfig(
            name="uncompressed-retention",
            source_paths=[str(source)],
            destination_path=str(tmp_path),
            compression="none",
        )
    )
    assert result.success, result.error_message
    backup_path = Path(result.backup_path)
    old_time = 1_000_000_000
    os.utime(backup_path, (old_time, old_time))

    assert manager.cleanup_old_backups(retention_days=30) == 1
    assert not backup_path.exists()


def test_gzip_backup_creation_roundtrips_through_restore(tmp_path):
    source = tmp_path / "source-directory"
    source.mkdir()
    payload = source / "important.txt"
    payload.write_text("important-data\n", encoding="utf-8")
    manager = BackupManager(str(tmp_path / "backups"))

    result = manager.create_backup(
        BackupConfig(
            name="gzip-roundtrip",
            source_paths=[str(source)],
            destination_path=str(tmp_path),
            compression="gzip",
        )
    )

    assert result.success, result.error_message
    backup_path = Path(result.backup_path)
    assert backup_path.name.endswith(".tar.gz")
    assert backup_path.read_bytes().startswith(b"\x1f\x8b")
    assert tarfile.is_tarfile(backup_path)

    shutil.rmtree(source)
    restore_to = tmp_path / "restored"

    assert manager.restore_backup(str(backup_path), str(restore_to))
    restored_payload = restore_to / source.name / "important.txt"
    assert restored_payload.read_text(encoding="utf-8") == "important-data\n"


def test_compressed_backup_preserves_empty_directories(tmp_path):
    source = tmp_path / "source-directory"
    empty_nested = source / "empty" / "nested"
    empty_nested.mkdir(parents=True)
    manager = BackupManager(str(tmp_path / "backups"))

    result = manager.create_backup(
        BackupConfig(
            name="empty-directory-roundtrip",
            source_paths=[str(source)],
            destination_path=str(tmp_path),
            compression="gzip",
        )
    )

    assert result.success, result.error_message
    shutil.rmtree(source)
    restore_to = tmp_path / "restored"

    assert manager.restore_backup(result.backup_path, str(restore_to))
    assert (restore_to / source.name / "empty" / "nested").is_dir()


def test_truncated_bz2_restore_does_not_overwrite_existing_files(tmp_path):
    source = tmp_path / "source-directory"
    source.mkdir()
    payload = random.Random(20261208).randbytes(1024 * 1024)
    (source / "important.bin").write_bytes(payload)
    manager = BackupManager(str(tmp_path / "backups"))
    result = manager.create_backup(
        BackupConfig(
            name="corrupt-bz2",
            source_paths=[str(source)],
            destination_path=str(tmp_path),
            compression="bz2",
        )
    )
    assert result.success, result.error_message

    backup_path = Path(result.backup_path)
    backup_bytes = backup_path.read_bytes()
    backup_path.write_bytes(backup_bytes[:-512])

    restore_to = tmp_path / "restore-target"
    target = restore_to / source.name / "important.bin"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"pre-existing-good-data\n")

    with pytest.raises(ValidationError):
        manager.restore_backup(str(backup_path), str(restore_to))

    assert target.read_bytes() == b"pre-existing-good-data\n"


def test_corrupted_gzip_restore_is_rejected_without_overwriting_files(tmp_path):
    source = tmp_path / "source-directory"
    source.mkdir()
    payload = random.Random(20261208).randbytes(256 * 1024)
    (source / "important.bin").write_bytes(payload)
    manager = BackupManager(str(tmp_path / "backups"))
    result = manager.create_backup(
        BackupConfig(
            name="corrupt-gzip",
            source_paths=[str(source)],
            destination_path=str(tmp_path),
            compression="gzip",
        )
    )
    assert result.success, result.error_message

    backup_path = Path(result.backup_path)
    backup_bytes = bytearray(backup_path.read_bytes())
    backup_bytes[len(backup_bytes) // 2] ^= 0xFF
    backup_path.write_bytes(backup_bytes)

    restore_to = tmp_path / "restore-target"
    target = restore_to / source.name / "important.bin"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"pre-existing-good-data\n")

    with pytest.raises(ValidationError):
        manager.restore_backup(str(backup_path), str(restore_to))

    assert target.read_bytes() == b"pre-existing-good-data\n"
