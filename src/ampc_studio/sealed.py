"""Encryption for temporary copies, with a key that exists only in this process.

The mask limits plaintext retained in the application's private staging files.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import BinaryIO, Protocol

PAGE_BYTES = 64 * 1024


class Sink(Protocol):
    def write(self, data: bytes | bytearray | memoryview) -> int: ...


class WorkingKey:
    """One key per file. Each position of that file may be written only once."""

    def __init__(self) -> None:
        self._key = secrets.token_bytes(32)

    def apply(self, position: int, data: bytes | bytearray | memoryview) -> bytes:
        """Encrypt or decrypt the bytes of the file that start at this position."""
        mask = bytearray()
        first = position // PAGE_BYTES
        end = position + len(data)
        for page in range(first, (end + PAGE_BYTES - 1) // PAGE_BYTES):
            length = min(PAGE_BYTES, end - page * PAGE_BYTES)
            mask += hashlib.shake_256(self._key + page.to_bytes(8, "big")).digest(length)
        skip = position - first * PAGE_BYTES
        value = int.from_bytes(data, "big") ^ int.from_bytes(mask[skip:], "big")
        return value.to_bytes(len(data), "big")


class SealedReader:
    def __init__(self, file: BinaryIO, key: WorkingKey) -> None:
        self._file, self._key, self._position = file, key, 0

    def read(self, count: int = -1) -> bytes:
        data = self._file.read(count)
        start, self._position = self._position, self._position + len(data)
        return self._key.apply(start, data)


class SealedWriter:
    def __init__(self, file: Sink, key: WorkingKey) -> None:
        self._file, self._key, self._position = file, key, 0

    def write(self, data: bytes | bytearray | memoryview) -> int:
        sealed = memoryview(self._key.apply(self._position, data))
        while sealed:
            written = self._file.write(sealed)
            if type(written) is not int or not 0 < written <= len(sealed):
                raise OSError("No se pudo completar la escritura del temporal privado.")
            self._position += written
            sealed = sealed[written:]
        return len(data)
