"""Файлове сховище журналів: потокове збереження з підрахунком SHA-256 і ледаче
читання.
"""

from __future__ import annotations

import gzip
import hashlib
import shutil
import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from itertools import islice
from pathlib import Path

from loganalyzer.domain.errors import InvalidInputError, PayloadTooLargeError
from loganalyzer.services.ports import StoredFile

CHUNK = 1024 * 1024
GZIP_MAGIC = b"\x1f\x8b"


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


class LocalLogStorage:
    def __init__(self, root: Path) -> None:
        self._root = root
        self._root.mkdir(parents=True, exist_ok=True)

    def _new_path(self, filename: str) -> Path:
        suffix = ".gz" if filename.endswith(".gz") else ".log"
        return self._root / f"{uuid.uuid4().hex}{suffix}"

    async def store(
        self, chunks: AsyncIterator[bytes], filename: str, max_bytes: int
    ) -> StoredFile:
        """Зберігає потік частинами, не завантажуючи файл у пам'ять."""
        dest = self._new_path(filename)
        h = hashlib.sha256()
        size = 0
        try:
            with dest.open("wb") as out:
                async for chunk in chunks:
                    size += len(chunk)
                    if size > max_bytes:
                        raise PayloadTooLargeError(
                            f"файл більший за {max_bytes} байт"
                        )
                    h.update(chunk)
                    out.write(chunk)
        except BaseException:
            dest.unlink(missing_ok=True)
            raise
        if size == 0:
            dest.unlink(missing_ok=True)
            raise InvalidInputError("порожній файл")
        return StoredFile(dest, h.hexdigest(), size, filename)

    def import_path(self, path: Path) -> StoredFile:
        """Копіює локальний файл (CLI) у сховище."""
        if not path.is_file():
            raise InvalidInputError(f"файл {path} не існує")
        dest = self._new_path(path.name)
        shutil.copyfile(path, dest)
        return StoredFile(
            dest, sha256_of(dest), dest.stat().st_size, path.name
        )

    @contextmanager
    def read_lines(self, path: Path, skip: int = 0) -> Iterator[Iterator[str]]:
        """Ледаче порядкове читання; підтримує .gz; некоректні байти
        замінюються.
        """
        with path.open("rb") as probe:
            is_gzip = probe.read(2) == GZIP_MAGIC
        opener = gzip.open if is_gzip else open
        with opener(
            path, "rt", encoding="utf-8", errors="replace", newline=""
        ) as fh:
            yield islice(fh, skip, None)

    def delete(self, path: Path) -> None:
        path.unlink(missing_ok=True)
