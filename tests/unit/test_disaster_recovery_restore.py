"""Regression tests for disaster-recovery restore safety."""

import gzip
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


def test_valid_backup_restore_still_replaces_target_contents(tmp_path):
    system, source, _ = _create_two_file_backup(tmp_path)
    restore_to, existing = _existing_restore_target(tmp_path, source)

    assert system.restore_backup("restore-test", str(restore_to))

    assert existing.read_text(encoding="utf-8") == "first-backup\n"
    assert (restore_to / source.name / "second.txt").read_text(
        encoding="utf-8"
    ) == "second-backup\n"
