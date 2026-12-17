"""Regression tests for the lightweight backup manager."""

import gzip
import shutil
import zlib
from pathlib import Path

from blncs.utils.lightweight_backup import LightweightBackupManager


def _tar_header(name: str, size: int) -> bytes:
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
    checksum = sum(header)
    header[148:156] = (f"{checksum:06o}" + "\0 ").encode("ascii")
    return bytes(header)


def _tar_member(name: str, payload: bytes) -> bytes:
    padding = bytes((512 - len(payload) % 512) % 512)
    return _tar_header(name, len(payload)) + payload + padding


def _write_truncated_gzip_tar(archive_path: Path) -> None:
    compressor = zlib.compressobj(zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, 31)
    first = _tar_member("source/first.txt", b"backup-first\n")
    second = _tar_member("source/second.txt", b"backup-second\n")
    first_compressed = compressor.compress(first) + compressor.flush(zlib.Z_SYNC_FLUSH)
    remaining = compressor.compress(second + bytes(1024)) + compressor.flush(
        zlib.Z_FINISH
    )
    archive_path.write_bytes(first_compressed + remaining[: len(remaining) // 2])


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


def test_truncated_tar_gz_restore_does_not_overwrite_existing_files(tmp_path):
    archive = tmp_path / "truncated.tar.gz"
    _write_truncated_gzip_tar(archive)
    manager = LightweightBackupManager(str(tmp_path / "backups"))

    restore_to = tmp_path / "restore"
    existing = restore_to / "source" / "first.txt"
    existing.parent.mkdir(parents=True)
    existing.write_text("existing-good\n", encoding="utf-8")

    assert not manager.restore_backup(str(archive), str(restore_to / "source"))

    assert existing.read_text(encoding="utf-8") == "existing-good\n"
    assert not (restore_to / "source" / "second.txt").exists()
