"""Regression tests for the core backup manager."""

import shutil
import tarfile
from pathlib import Path

from blncs.core.backup_manager import BackupConfig, BackupManager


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
