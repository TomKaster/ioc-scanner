"""Hash local files in fixed-size chunks, so a large file never sits in memory whole."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

CHUNK_SIZE = 1 << 20  # 1 MiB


@dataclass(frozen=True)
class FileHashes:
    path: Path
    size: int
    md5: str
    sha1: str
    sha256: str


def hash_file(path: Path, chunk_size: int = CHUNK_SIZE) -> FileHashes:
    """MD5, SHA-1 and SHA-256 of a file in one pass. Raises ``OSError`` if it can't be read."""
    md5 = hashlib.md5(usedforsecurity=False)
    sha1 = hashlib.sha1(usedforsecurity=False)
    sha256 = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while chunk := fh.read(chunk_size):
            size += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return FileHashes(path, size, md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest())


def human_size(size: int) -> str:
    value = float(size)
    for unit in ("bytes", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{size} bytes" if unit == "bytes" else f"{value:.1f} {unit}"
        value /= 1024
    raise AssertionError("unreachable")
