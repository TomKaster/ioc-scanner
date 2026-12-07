from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from ioc_scanner.hashing import hash_file, human_size

# Not EICAR: antivirus (Defender on Windows CI) may quarantine it mid-test. These are the
# FIPS 180 / RFC 1321 test vectors for "abc".
ABC = b"abc"


def test_known_hashes(tmp_path: Path) -> None:
    path = tmp_path / "abc.txt"
    path.write_bytes(ABC)
    fh = hash_file(path)
    assert fh.md5 == "900150983cd24fb0d6963f7d28e17f72"
    assert fh.sha1 == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert fh.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert fh.size == 3
    assert fh.path == path


@pytest.mark.parametrize("chunk", [1, 7, 4096])
def test_chunking_does_not_change_the_hash(tmp_path: Path, chunk: int) -> None:
    data = bytes(range(256)) * 41  # not a multiple of any chunk size used
    path = tmp_path / "blob.bin"
    path.write_bytes(data)
    fh = hash_file(path, chunk_size=chunk)
    assert fh.sha256 == hashlib.sha256(data).hexdigest()
    assert fh.md5 == hashlib.md5(data).hexdigest()
    assert fh.size == len(data)


def test_empty_file(tmp_path: Path) -> None:
    path = tmp_path / "empty"
    path.write_bytes(b"")
    fh = hash_file(path)
    assert fh.sha256 == hashlib.sha256(b"").hexdigest()
    assert fh.size == 0


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        hash_file(tmp_path / "nope")


@pytest.mark.parametrize(
    ("size", "text"),
    [
        (0, "0 bytes"),
        (1023, "1023 bytes"),
        (1024, "1.0 KB"),
        (5 * 1024**2, "5.0 MB"),
        (3 * 1024**4, "3072.0 GB"),
    ],
)
def test_human_size(size: int, text: str) -> None:
    assert human_size(size) == text
