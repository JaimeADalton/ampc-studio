"""Seven balanced Feistel rounds over a seekable, private working file."""

from __future__ import annotations

import hmac
import struct
from collections.abc import Callable, Iterator
from typing import BinaryIO

ROUNDS = 7
CHUNK_BYTES = 64 * 1024
_ROUND_DOMAIN = b"AMPC6/qIND/round"
_ROUND_INPUT = struct.Struct(">QB")
_COUNTER = struct.Struct(">Q")


def slices(length: int) -> Iterator[tuple[int, int]]:
    for offset in range(0, length, CHUNK_BYTES):
        yield offset, min(length - offset, CHUNK_BYTES)


def _read(work: BinaryIO, offset: int, length: int) -> bytes:
    work.seek(offset)
    data = work.read(length)
    if len(data) != length:
        raise OSError("No se pudo leer el archivo de trabajo completo.")
    return data


def permute(
    work: BinaryIO,
    size: int,
    key: bytes,
    *,
    inverse: bool,
    cancel_check: Callable[[], None] | None = None,
    on_round: Callable[[int], None] | None = None,
    observe: Callable[[int, int, bytes, bytes], None] | None = None,
) -> None:
    """Forward leaves Y as R||L on disk. Inverse expects that order and restores S."""
    half = size // 2
    left, right = (half, 0) if inverse else (0, half)
    rounds = range(ROUNDS - 1, -1, -1) if inverse else range(ROUNDS)
    for index in rounds:
        if on_round:
            on_round(index + 1)
        changed, fixed = (right, left) if inverse else (left, right)
        prefix = hmac.new(key, _ROUND_DOMAIN + _ROUND_INPUT.pack(half, index), "sha512")
        for offset, length in slices(half):
            if cancel_check:
                cancel_check()
            prefix.update(_read(work, fixed + offset, length))

        for offset, length in slices(half):
            if cancel_check:
                cancel_check()
            mask = bytearray()
            for counter in range(offset // 64, (offset + length + 63) // 64):
                block_mac = prefix.copy()
                block_mac.update(_COUNTER.pack(counter))
                mask.extend(block_mac.digest())
            mask = mask[:length]
            before = _read(work, changed + offset, length)
            after = (int.from_bytes(before, "big") ^ int.from_bytes(mask, "big")).to_bytes(length, "big")
            work.seek(changed + offset)
            if work.write(after) != length:
                raise OSError("No se pudo completar una ronda en el archivo de trabajo.")
            if observe is not None:
                # In encryption order, so both directions report the same bytes.
                observe(index + 1, changed + offset, *((after, before) if inverse else (before, after)))
        left, right = right, left
