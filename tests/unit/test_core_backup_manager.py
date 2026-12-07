"""Regression tests for the core backup manager."""

import random
import shutil
import tarfile
from pathlib import Path

import pytest

from blncs.core.backup_manager import BackupConfig, BackupManager
from blncs.core.exceptions import ValidationError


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
