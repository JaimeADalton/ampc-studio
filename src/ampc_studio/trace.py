"""In-memory trace of the real blocks of one job, for the local animation.

The engine hands over every block it finishes. The intermediate values of one
block are recomputed only when requested, and they are returned only if they
reproduce exactly the bytes the engine produced.

A trace holds file contents, the inner AMPC key of each traced record and the
bytes of those records after each whole-file Feistel round. It never receives
the recovery key or the Feistel and HMAC keys, and the web job drops it on
failure, cancellation, cleanup and expiry.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from . import algorithm as core
from . import wide
from .errors import AMPCError
from .format6 import (
    AMPC_MODE,
    BLOCK_BYTES,
    HEADER,
    INNER,
    LENGTH,
    PREFIX_BYTES,
    ROUNDS,
    TAG_BYTES,
    HeaderInfo,
)

MAX_TRACED_BYTES = 10 * 1024 * 1024  # Of encoded records: more than 8 MiB of the file.
COORDINATE_BYTES = 32
CONTEXT_BLOCKS = 8
SAMPLES = 128  # Bytes of each half of the file in its picture after every Feistel round.


@dataclass
class _Record:
    key: bytes
    encoded_offset: int
    source_offset: int
    inverse: bool
    body: bytearray
    coordinates: bytearray
    started: float = field(default_factory=time.perf_counter)
    updated: float = field(default_factory=time.perf_counter)

    def add(self, output: bytes) -> None:
        (self.body if self.inverse else self.coordinates).extend(output)
        self.updated = time.perf_counter()

    @property
    def done(self) -> int:
        return min(len(self.body) // BLOCK_BYTES, len(self.coordinates) // COORDINATE_BYTES)

    @property
    def total(self) -> int:
        return max(len(self.body) // BLOCK_BYTES, len(self.coordinates) // COORDINATE_BYTES)


def _hex(value: int) -> str:
    return value.to_bytes(COORDINATE_BYTES, "big").hex()


def _nibbles(keys: tuple[int, ...]) -> str:
    return "".join(f"{key:x}" for key in keys)


class JobTrace:
    def __init__(self) -> None:
        self._info: HeaderInfo | None = None
        self._records: list[_Record] = []
        self._mix: dict[int, list[tuple[int, bytes]]] = {}
        self._picture = [bytearray(2 * SAMPLES) for _ in range(wide.ROUNDS + 1)]
        self._prefix = b""
        self._seals: tuple[bytes, ...] = ()
        self.size = 0  # Of the whole body that the Feistel rounds mix.

    def start(self, info: HeaderInfo) -> None:
        self._info = info

    def record(
        self, key: bytes, encoded_offset: int, *, body: bytes = b"", coordinates: bytes = b""
    ) -> core.Observe:
        """Register a record and return the sink for its blocks, or None once over budget."""
        size = len(coordinates) or len(body) // BLOCK_BYTES * COORDINATE_BYTES
        if self._info is None or encoded_offset + LENGTH.size + size > MAX_TRACED_BYTES:
            return None
        record = _Record(
            key, encoded_offset, len(self._records) * self._info.chunk_size, not body,
            bytearray(body), bytearray(coordinates),
        )
        self._records.append(record)
        return record.add

    def round_mix(self, number: int, position: int, plain: bytes, mixed: bytes) -> None:
        """Keep what each Feistel round writes over the traced records, and a sample of the rest."""
        half = self.size // 2
        side, start = divmod(position, half)
        for sample in range(-(-start * SAMPLES // half), -(-(start + len(mixed)) * SAMPLES // half)):
            at, cell = sample * half // SAMPLES - start, side * SAMPLES + sample
            # A half stays the same during the round that changes the other one.
            for state in range(max(0, number - 2), number):
                self._picture[state][cell] = plain[at]
            for state in range(number, min(number + 2, len(self._picture))):
                self._picture[state][cell] = mixed[at]
        slices = self._mix.setdefault(number, [])
        if position < MAX_TRACED_BYTES:
            slices.append((position, mixed))

    def seal(self, prefix: bytes, content: bytes, envelope: bytes) -> None:
        self._prefix = prefix
        self._seals = (prefix[HEADER.size : -LENGTH.size], content, envelope)

    def _mixed(self) -> int:
        """Finished Feistel rounds. The last one started counts once the file is sealed."""
        return max(0, len(self._mix) - (not self._seals))

    def _journey(self, offset: int, state: bytes) -> list[str]:
        """A coordinate before the first Feistel round and after each finished one."""
        states, finished = [state], self._mixed()
        for number in sorted(self._mix)[:finished]:
            current = bytearray(states[-1])
            for position, mixed in self._mix[number]:
                low = max(position, offset)
                high = min(position + len(mixed), offset + COORDINATE_BYTES)
                if low < high:
                    current[low - offset : high - offset] = mixed[low - position : high - position]
            states.append(bytes(current))
        return [value.hex() for value in states]

    def summary(self, *, reveal: bool = True) -> dict | None:
        info = self._info
        if info is None:
            return None
        records = list(self._records) if reveal else []
        return {
            "salt": info.salt.hex(),
            "nonce": info.nonce.hex(),
            "diversifier": info.diversifier.hex(),
            "records": [[record.total, record.done] for record in records],
            "mixed": self._mixed() if reveal else 0,
            # Seconds, since the first record began, between which the engine transformed each one.
            "times": [[record.started - records[0].started, record.updated - records[0].started]
                      for record in records],
        }

    def block(self, number: int, index: int) -> dict | None:
        """Every intermediate value of one processed block, in the order the engine used."""
        info = self._info
        if info is None or number >= len(self._records) or index >= self._records[number].done:
            return None
        record = self._records[number]
        key, inverse = record.key, record.inverse
        plain = bytes(record.body[index * BLOCK_BYTES : (index + 1) * BLOCK_BYTES])
        stored = bytes(record.coordinates[index * COORDINATE_BYTES : (index + 1) * COORDINATE_BYTES])

        chain, link = core._initial_chain(key, info.nonce, info.diversifier, AMPC_MODE, ROUNDS), b""
        for previous in range(index):
            start, link = previous * COORDINATE_BYTES, chain
            chain = core._advance_chain(
                key, chain, bytes(record.coordinates[start : start + COORDINATE_BYTES]), previous
            )
        domain = core._block_domain(key, info.nonce, info.diversifier, chain, index, AMPC_MODE)
        matrix_seed = core._matrix_seed_v5(key, domain, chain, index, AMPC_MODE, COORDINATE_BYTES)
        veil_seed = core._veil_seed(key, domain, index, AMPC_MODE, COORDINATE_BYTES)
        first = index * BLOCK_BYTES
        seeds = (chain, domain, matrix_seed, veil_seed, core._symbol_seed(key, domain, first))

        if inverse:
            rounds, coordinate = _rounds(stored, veil_seed, inverse)
            d = int.from_bytes(coordinate, "big")
            a, b, c, modulus = core._matrix_fixed_entries(matrix_seed, COORDINATE_BYTES)
            determinant = core._recover_determinant_from_coordinate(d, matrix_seed, COORDINATE_BYTES)
            steps = [a * d % modulus, b * c % modulus, determinant]
            digits = core._unpack_digits(determinant, BLOCK_BYTES, AMPC_MODE)
            packing = [determinant // core.STRICT_BASE ** (i + 1) for i in range(BLOCK_BYTES)]
            matches = core._decode_vigenere_digits(digits, key, domain, first, AMPC_MODE) == plain
        else:
            digits = core._encode_vigenere_digits(plain, key, domain, first, AMPC_MODE)
            packing = [core._pack_digits(digits[: i + 1], AMPC_MODE) for i in range(BLOCK_BYTES)]
            determinant = packing[-1]
            a, b, c, d, modulus = core._matrix_coordinate_from_determinant(
                determinant, matrix_seed, COORDINATE_BYTES
            )
            steps = [b * c % modulus, (determinant + b * c) % modulus, pow(a, -1, modulus), d]
            rounds, result = _rounds(d.to_bytes(COORDINATE_BYTES, "big"), veil_seed, inverse)
            matches = result == stored
        if not matches:
            raise AMPCError("La traza no coincide con la salida del motor.")

        positions = []
        for i, digit in enumerate(digits):
            seed = core._symbol_seed(key, domain, first + i)
            subkeys = core._symbol_round_keys(seed)
            shift = core._password_index_for_position(seed, subkeys)
            positions.append({
                "alphabet": bytes(core._permute_symbol(symbol, subkeys) for symbol in range(256)).hex(),
                "index": digit - shift, "shift": shift, "digit": digit,
                "keys": _nibbles(subkeys),
            })

        offset = record.encoded_offset + LENGTH.size + index * COORDINATE_BYTES
        half = self.size // 2
        # The container stores the second half first, so a block across the middle is split.
        places = [PREFIX_BYTES + (offset + half) % self.size] if self.size else []
        if offset < half < offset + COORDINATE_BYTES:
            places.append(PREFIX_BYTES)
        tags = (HEADER.size, PREFIX_BYTES + self.size, PREFIX_BYTES + self.size + TAG_BYTES)
        window = max(0, index - CONTEXT_BLOCKS // 2)
        _, kind, _, _, length = INNER.unpack_from(record.body)
        return {
            "record": number, "block": index, "inverse": inverse,
            "manifest": kind == 2, "length": length,
            "plain": plain.hex(),
            "context": bytes(record.body[window * BLOCK_BYTES : (window + CONTEXT_BLOCKS) * BLOCK_BYTES]).hex(),
            "context_block": window,
            "source_offset": record.source_offset + first - INNER.size,
            "positions": positions,
            "determinant": _hex(determinant),
            "packing": [_hex(value) for value in packing],
            "matrix": [_hex(value) for value in (a, b, c, d)],
            "steps": [_hex(value) for value in steps],
            "rounds": rounds,
            "stored": stored.hex(),
            "previous": bytes(record.coordinates[(index - 1) * COORDINATE_BYTES : index * COORDINATE_BYTES]).hex()
            if index else "",
            "link": link.hex(),
            "seeds": [value.hex() for value in seeds],
            "encoded_offset": offset,
            "size": self.size,
            "mix": self._journey(offset, stored),
            "places": places,
            # The first picture needs two rounds, one for each half.
            "picture": [state.hex() for state in self._picture[: self._mixed() + 1]] if self._mixed() > 1 else [],
            "prefix": self._prefix.hex(),
            "seals": [[place, tag.hex()] for place, tag in zip(tags, self._seals, strict=False)],
        }


def _rounds(block: bytes, seed: bytes, inverse: bool) -> tuple[list[dict], bytes]:
    """Run the veil, keeping the state after each pass. States are in encryption order."""
    state, result = bytearray(block), []
    for r in range(ROUNDS - 1, -1, -1) if inverse else range(ROUNDS):
        materials = [core._round_material(seed, r, phase, COORDINATE_BYTES) for phase in (0, 1)]
        turn = core._rotation(seed, r, COORDINATE_BYTES)
        if inverse:
            rotated = state
            second = core._rotate_right(rotated, turn)
            first = core._inverse_reverse_phase(second, materials[1], r)
            start = state = core._inverse_forward_phase(first, materials[0], r)
        else:
            start = state
            first = core._forward_phase(start, materials[0], r)
            second = core._reverse_phase(first, materials[1], r)
            rotated = state = core._rotate_left(second, turn)
        result.append({
            "round": r, "turn": turn,
            "states": [bytes(value).hex() for value in (start, first, second, rotated)],
            "passes": [{
                "edge": core._material_constant(material),
                "masks": [core._material_mask(material, i) for i in range(COORDINATE_BYTES)],
                # Value that enters (or leaves, when inverting) the substitution.
                "mixed": [core._invert_symbol(output[i], core._material_round_keys(material, i))
                          for i in range(COORDINATE_BYTES)],
                "keys": [_nibbles(core._material_round_keys(material, i)) for i in range(COORDINATE_BYTES)],
            } for material, output in zip(materials, (first, second), strict=True)],
        })
    return result, bytes(state)
