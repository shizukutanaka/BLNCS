"""Regression tests for disaster-recovery restore safety."""

import gzip
import json
import zlib
from pathlib import Path

from blncs.core.disaster_recovery import BackupType, DisasterRecoverySystem


def _tar_header(name: str, size: int, corrupt_checksum: bool = False) -> bytes:
    header = bytearray(512)
    encoded_name = name.encode("ascii")
    header[: len(encoded_name)] = encoded_name
    header[100:108] = b"0000644\0"
    header[108:116] = b"0000000\0"
    header[116:124] = b"0000000\0"
    header[124:136] = (f"{size:011o}" + "\0").encode("ascii")
    header[136:148] = b"00000000000\0"
    header[156:157] = b"0"
    header[257:263] = b"ustar\0"
    header[263:265] = b"00"
    header[148:156] = b"        "
    checksum = sum(header) + (1 if corrupt_checksum else 0)
    header[148:156] = (f"{checksum:06o}" + "\0 ").encode("ascii")
    return bytes(header)


def _padded_member(name: str, payload: bytes, corrupt_checksum: bool = False) -> bytes:
    padding = bytes((512 - len(payload) % 512) % 512)
    return _tar_header(name, len(payload), corrupt_checksum) + payload + padding


def _first_member() -> bytes:
    return _padded_member("source/first.txt", b"first-backup\n")


def _second_member() -> bytes:
    payload = bytes(range(256)) * 8
    return _padded_member("source/second.txt", payload)


def _write_truncated_gzip_tar(archive_path: Path) -> None:
    compressor = zlib.compressobj(zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, 31)
    first_compressed = compressor.compress(_first_member()) + compressor.flush(
        zlib.Z_SYNC_FLUSH
    )
    remaining_compressed = compressor.compress(_second_member() + bytes(1024))
    remaining_compressed += compressor.flush(zlib.Z_FINISH)
    archive_path.write_bytes(
        first_compressed + remaining_compressed[: len(remaining_compressed) // 2]
    )


def _write_bad_header_gzip_tar(archive_path: Path) -> None:
    archive = (
        _first_member()
        + _padded_member("source/second.txt", b"second-backup\n", corrupt_checksum=True)
        + bytes(1024)
    )
    archive_path.write_bytes(gzip.compress(archive))


def _create_two_file_backup(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "first.txt").write_text("first-backup\n", encoding="utf-8")
    (source / "second.txt").write_text("second-backup\n", encoding="utf-8")

    system = DisasterRecoverySystem(str(tmp_path / "backups"))
    metadata = system.create_backup(
        [str(source)], BackupType.FULL, backup_id="restore-test"
    )
    assert metadata is not None
    return system, source, Path(metadata.backup_path)


def _existing_restore_target(tmp_path, source: Path):
    restore_to = tmp_path / "restore"
    existing = restore_to / source.name / "first.txt"
    existing.parent.mkdir(parents=True)
    existing.write_text("existing-content\n", encoding="utf-8")
    return restore_to, existing


def test_backup_with_only_missing_sources_is_not_reported_successful(tmp_path):
    backup_root = tmp_path / "backups"
    system = DisasterRecoverySystem(str(backup_root))

    metadata = system.create_backup(
        [str(tmp_path / "does-not-exist")], BackupType.FULL, backup_id="missing"
    )

    assert metadata is None
    assert system.list_backups() == []
    assert list(backup_root.iterdir()) == []


def test_metadata_loader_drops_entries_with_wrong_field_types(tmp_path):
    backup_root = tmp_path / "backups"
    backup_root.mkdir()
    archive = tmp_path / "valid-backup.tar.gz"
    archive.write_bytes(b"backup")
    valid_entry = {
        "backup_id": "valid",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "backup_type": "full",
        "status": "completed",
        "size_bytes": 1,
        "file_count": 1,
        "checksum": "checksum",
        "source_paths": [],
        "backup_path": str(archive),
        "duration_seconds": 0.1,
    }
    malformed_entry = dict(valid_entry)
    malformed_entry["backup_id"] = "malformed"
    malformed_entry["size_bytes"] = "1"
    (backup_root / "backups.json").write_text(
        json.dumps({"backups": [malformed_entry, valid_entry]}),
        encoding="utf-8",
    )

    system = DisasterRecoverySystem(str(backup_root))

    assert [backup.backup_id for backup in system.list_backups()] == ["valid"]
    assert system.dropped_entry_count == 1
    assert system.get_backup_stats()["total_size_mb"] == 0.0


def test_truncated_archive_restore_does_not_overwrite_existing_files(tmp_path):
    system, source, archive_path = _create_two_file_backup(tmp_path)
    _write_truncated_gzip_tar(archive_path)
    restore_to, existing = _existing_restore_target(tmp_path, source)

    assert not system.restore_backup(
        "restore-test", str(restore_to), verify_before_restore=False
    )

    assert existing.read_text(encoding="utf-8") == "existing-content\n"
    assert not (restore_to / source.name / "second.txt").exists()


def test_incomplete_archive_is_not_reported_as_successful_restore(tmp_path):
    system, source, archive_path = _create_two_file_backup(tmp_path)
    _write_bad_header_gzip_tar(archive_path)
    restore_to, existing = _existing_restore_target(tmp_path, source)

    assert not system.restore_backup(
        "restore-test", str(restore_to), verify_before_restore=False
    )

    assert existing.read_text(encoding="utf-8") == "existing-content\n"
    assert not (restore_to / source.name / "second.txt").exists()


def test_backup_restore_preserves_empty_directories(tmp_path):
    source = tmp_path / "source"
    empty_nested = source / "empty" / "nested"
    empty_nested.mkdir(parents=True)
    system = DisasterRecoverySystem(str(tmp_path / "backups"))
    metadata = system.create_backup(
        [str(source)], BackupType.FULL, backup_id="empty-directory-test"
    )
    assert metadata is not None
    restore_to = tmp_path / "restore"

    assert system.restore_backup("empty-directory-test", str(restore_to))

    assert (restore_to / source.name / "empty" / "nested").is_dir()


def test_valid_backup_restore_still_replaces_target_contents(tmp_path):
    system, source, _ = _create_two_file_backup(tmp_path)
    restore_to, existing = _existing_restore_target(tmp_path, source)

    assert system.restore_backup("restore-test", str(restore_to))

    assert existing.read_text(encoding="utf-8") == "first-backup\n"
    assert (restore_to / source.name / "second.txt").read_text(
        encoding="utf-8"
    ) == "second-backup\n"
