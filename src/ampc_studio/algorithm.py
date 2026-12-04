"""Reconstructed AMPC v5 mathematical core and optional equivalent C backend.

The labels, integer conventions, transforms and chaining are reproduced from
the complete reference code retained in the conversation. Current tests must
be rerun after reconstruction; historical test counts are not current evidence.
The custom cipher remains experimental. Use the authenticated service for files.
"""

from __future__ import annotations

import ctypes
import hmac
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TypedDict

from .errors import (
    AMPCError,
    AuthenticationError,
    FormatError,
    ResourceLimitError,
    ValidationError,
)

MODE_STRICT_SUM = 1
MODE_MODULAR_SUM = 2
STRICT_BASE = 511
STRICT_BLOCK_SYMBOLS = 28
MODULAR_BLOCK_SYMBOLS = 32
MAX_INNER_BYTES = 16 * 1024 * 1024
_NATIVE_BATCH_BLOCKS = 64
BytesLike = bytes | bytearray | memoryview
CancelCheck = Callable[[], None] | None
# Receives the output of each block, or batch of blocks, as soon as it exists.
Observe = Callable[[bytes], None] | None


class BackendInfo(TypedDict):
    backend: str
    native_available: bool
    detail: str


class BlockExplanation(TypedDict):
    mode: int
    block_bytes: int
    digits: list[int]
    determinant: int
    matrix: list[int]
    modulus: int
    recovered_determinant: int
    stored_coordinate_hex: str


_native: ctypes.CDLL | None = None
_native_reason = "El acelerador opcional no está instalado."


def _hkdf_expand_like(key: bytes, label: bytes, length: int) -> bytes:
    """Historical HMAC expander, not the standardized RFC5869 HKDF interface."""
    if length < 0:
        raise ValueError("length inválido")
    out, previous, counter = bytearray(), b"", 1
    while len(out) < length:
        previous = hmac.digest(
            key, previous + label + counter.to_bytes(4, "big"), "sha256"
        )
        out.extend(previous)
        counter += 1
    return bytes(out[:length])


def _ceil_bytes_for_base_power(base: int, count: int) -> int:
    if count < 0:
        raise ValueError("count inválido")
    return max(1, ((pow(base, count) - 1).bit_length() + 7) // 8) if count else 0


def _block_plain_size(mode: int) -> int:
    if mode == 1:
        return 28
    if mode == 2:
        return 32
    raise ValueError("modo determinante no soportado")


def _block_cipher_size(mode: int, plain_count: int) -> int:
    if plain_count < 0:
        raise ValueError("plain_count inválido")
    if mode == 1:
        return _ceil_bytes_for_base_power(511, plain_count)
    if mode == 2:
        return plain_count
    raise ValueError("modo determinante no soportado")


def _symbol_seed(key: bytes, nonce: bytes, index: int) -> bytes:
    return hmac.digest(key, b"symbol" + nonce + index.to_bytes(16, "big"), "sha256")


def _symbol_round_keys(seed: bytes) -> tuple[int, ...]:
    material = _hkdf_expand_like(seed, b"alphabet-feistel", 8)
    return tuple(nibble for value in material for nibble in (value & 15, value >> 4))[
        :12
    ]


def _feistel_f(right: int, key: int) -> int:
    return ((right * 7) ^ key ^ ((right << 1) & 15) ^ (right >> 1)) & 15


def _permute_symbol(index: int, round_keys: Sequence[int]) -> int:
    if not 0 <= index <= 255:
        raise ValueError("símbolo fuera de rango")
    left, right = index >> 4, index & 15
    for key in round_keys:
        left, right = right, (left ^ _feistel_f(right, key)) & 15
    return (left << 4) | right


def _invert_symbol(symbol: int, round_keys: Sequence[int]) -> int:
    if not 0 <= symbol <= 255:
        raise ValueError("símbolo fuera de rango")
    left, right = symbol >> 4, symbol & 15
    for key in reversed(round_keys):
        left, right = (right ^ _feistel_f(left, key)) & 15, left
    return (left << 4) | right


def _password_index_for_position(seed: bytes, round_keys: Sequence[int]) -> int:
    return _invert_symbol(_hkdf_expand_like(seed, b"password-symbol", 1)[0], round_keys)


def _encode_vigenere_digits(
    block: bytes, key: bytes, nonce: bytes, offset: int, mode: int
) -> list[int]:
    result = []
    for local, symbol in enumerate(block):
        seed = _symbol_seed(key, nonce, offset + local)
        keys = _symbol_round_keys(seed)
        digit = _invert_symbol(symbol, keys) + _password_index_for_position(seed, keys)
        if mode == 2:
            digit &= 255
        elif mode != 1:
            raise ValueError("modo determinante inválido")
        result.append(digit)
    return result


def _decode_vigenere_digits(
    digits: Sequence[int], key: bytes, nonce: bytes, offset: int, mode: int
) -> bytes:
    out = bytearray()
    for local, digit in enumerate(digits):
        seed = _symbol_seed(key, nonce, offset + local)
        keys = _symbol_round_keys(seed)
        index = int(digit) - _password_index_for_position(seed, keys)
        if mode == 1:
            if not 0 <= index <= 255:
                raise AuthenticationError(
                    "Determinante estricto incompatible con la clave."
                )
        elif mode == 2:
            index &= 255
        else:
            raise ValueError("modo determinante inválido")
        out.append(_permute_symbol(index, keys))
    return bytes(out)


def _pack_digits(digits: Sequence[int], mode: int) -> int:
    if mode not in (1, 2):
        raise ValueError("modo determinante inválido")
    base = 511 if mode == 1 else 256
    value, multiplier = 0, 1
    for digit in digits:
        if not 0 <= int(digit) < base:
            raise ValueError("dígito fuera de rango")
        value += int(digit) * multiplier
        multiplier *= base
    return value


def _unpack_digits(value: int, count: int, mode: int) -> list[int]:
    if count < 0:
        raise ValueError("count inválido")
    if mode not in (1, 2):
        raise ValueError("modo determinante inválido")
    base = 511 if mode == 1 else 256
    result, remaining = [], int(value)
    for _ in range(count):
        remaining, digit = divmod(remaining, base)
        result.append(digit)
    if remaining:
        raise AuthenticationError("Determinante fuera de rango.")
    return result


def _matrix_fixed_entries(seed: bytes, out_bytes: int) -> tuple[int, int, int, int]:
    if out_bytes < 1:
        raise ValueError("out_bytes inválido")
    modulus = 1 << (8 * out_bytes)
    material = _hkdf_expand_like(seed, b"implicit-matrix", out_bytes * 3)
    a = int.from_bytes(material[:out_bytes], "big") | 1
    b = int.from_bytes(material[out_bytes : 2 * out_bytes], "big")
    c = int.from_bytes(material[2 * out_bytes : 3 * out_bytes], "big")
    return a, b, c, modulus


def _matrix_coordinate_from_determinant(
    determinant: int, seed: bytes, out_bytes: int
) -> tuple[int, int, int, int, int]:
    a, b, c, modulus = _matrix_fixed_entries(seed, out_bytes)
    d = ((int(determinant) + b * c) * pow(a, -1, modulus)) % modulus
    return a, b, c, d, modulus


def _recover_determinant_from_coordinate(d: int, seed: bytes, out_bytes: int) -> int:
    a, b, c, modulus = _matrix_fixed_entries(seed, out_bytes)
    return (a * int(d) - b * c) % modulus


def _veil_seed(
    key: bytes, nonce: bytes, index: int, mode: int, out_bytes: int
) -> bytes:
    return hmac.digest(
        key,
        b"det-v2-veil"
        + nonce
        + bytes([mode])
        + index.to_bytes(16, "big")
        + out_bytes.to_bytes(2, "big"),
        "sha256",
    )


def _round_material(seed: bytes, index: int, phase: int, out_bytes: int) -> bytes:
    return _hkdf_expand_like(
        seed, b"round" + index.to_bytes(2, "big") + bytes([phase]), 1 + out_bytes * 7
    )


def _material_constant(material: bytes) -> int:
    return material[0]


def _material_mask(material: bytes, position: int) -> int:
    return material[1 + position * 7]


def _material_round_keys(material: bytes, position: int) -> tuple[int, ...]:
    chunk = material[2 + position * 7 : 8 + position * 7]
    return tuple(nibble for value in chunk for nibble in (value & 15, value >> 4))


def _rotation(seed: bytes, index: int, out_bytes: int) -> int:
    if out_bytes <= 1:
        return 0
    return (
        int.from_bytes(
            _hkdf_expand_like(seed, b"rotate" + index.to_bytes(2, "big"), 2), "big"
        )
        % out_bytes
    )


def _rotate_left(data: bytearray, amount: int) -> bytearray:
    if not data:
        return bytearray(data)
    amount %= len(data)
    return bytearray(data[amount:] + data[:amount])


def _rotate_right(data: bytearray, amount: int) -> bytearray:
    if not data:
        return bytearray(data)
    amount %= len(data)
    return bytearray(data[-amount:] + data[:-amount]) if amount else bytearray(data)


def _forward_phase(state: bytearray, material: bytes, round_index: int) -> bytearray:
    out = bytearray(state)
    previous = material[0]
    for i in range(len(out)):
        mixed = (
            out[i] + previous + _material_mask(material, i) + i + round_index
        ) & 255
        out[i] = _permute_symbol(mixed, _material_round_keys(material, i))
        previous = out[i]
    return out


def _inverse_forward_phase(
    state: bytearray, material: bytes, round_index: int
) -> bytearray:
    updated, out = bytes(state), bytearray(state)
    previous = material[0]
    for i in range(len(out)):
        mixed = _invert_symbol(updated[i], _material_round_keys(material, i))
        out[i] = (
            mixed - previous - _material_mask(material, i) - i - round_index
        ) & 255
        previous = updated[i]
    return out


def _reverse_phase(state: bytearray, material: bytes, round_index: int) -> bytearray:
    out = bytearray(state)
    next_value = material[0]
    for i in range(len(out) - 1, -1, -1):
        mixed = (
            out[i]
            + next_value
            + _material_mask(material, i)
            + len(out)
            - 1
            - i
            + round_index
        ) & 255
        out[i] = _permute_symbol(mixed, _material_round_keys(material, i))
        next_value = out[i]
    return out


def _inverse_reverse_phase(
    state: bytearray, material: bytes, round_index: int
) -> bytearray:
    updated, out = bytes(state), bytearray(state)
    next_value = material[0]
    for i in range(len(out) - 1, -1, -1):
        mixed = _invert_symbol(updated[i], _material_round_keys(material, i))
        out[i] = (
            mixed
            - next_value
            - _material_mask(material, i)
            - (len(out) - 1 - i)
            - round_index
        ) & 255
        next_value = updated[i]
    return out


def _veil_permute(
    block: bytes, key: bytes, nonce: bytes, index: int, mode: int, rounds: int
) -> bytes:
    state = bytearray(block)
    if not state:
        return b""
    seed = _veil_seed(key, nonce, index, mode, len(state))
    for r in range(rounds):
        state = _forward_phase(state, _round_material(seed, r, 0, len(state)), r)
        state = _reverse_phase(state, _round_material(seed, r, 1, len(state)), r)
        state = _rotate_left(state, _rotation(seed, r, len(state)))
    return bytes(state)


def _veil_invert(
    block: bytes, key: bytes, nonce: bytes, index: int, mode: int, rounds: int
) -> bytes:
    state = bytearray(block)
    if not state:
        return b""
    seed = _veil_seed(key, nonce, index, mode, len(state))
    for r in range(rounds - 1, -1, -1):
        state = _rotate_right(state, _rotation(seed, r, len(state)))
        state = _inverse_reverse_phase(
            state, _round_material(seed, r, 1, len(state)), r
        )
        state = _inverse_forward_phase(
            state, _round_material(seed, r, 0, len(state)), r
        )
    return bytes(state)


def _initial_chain(
    key: bytes, nonce: bytes, diversifier: bytes, mode: int, rounds: int
) -> bytes:
    return hmac.digest(
        key, b"det-v5-chain0" + nonce + diversifier + bytes([mode, rounds]), "sha256"
    )


def _block_domain(
    key: bytes, nonce: bytes, diversifier: bytes, chain: bytes, index: int, mode: int
) -> bytes:
    return hmac.digest(
        key,
        b"det-v5-block-domain"
        + nonce
        + diversifier
        + chain
        + index.to_bytes(16, "big")
        + bytes([mode]),
        "sha256",
    )


def _matrix_seed_v5(
    key: bytes, domain: bytes, chain: bytes, index: int, mode: int, out_bytes: int
) -> bytes:
    return hmac.digest(
        key,
        b"det-v5-matrix-seed"
        + domain
        + chain
        + index.to_bytes(16, "big")
        + bytes([mode])
        + out_bytes.to_bytes(2, "big"),
        "sha256",
    )


def _advance_chain(key: bytes, chain: bytes, coordinate: bytes, index: int) -> bytes:
    return hmac.digest(
        key,
        b"det-v5-chain"
        + chain
        + index.to_bytes(16, "big")
        + len(coordinate).to_bytes(2, "big")
        + coordinate,
        "sha256",
    )


def _block_to_stored_coordinate(
    block: bytes,
    key: bytes,
    nonce: bytes,
    diversifier: bytes,
    chain: bytes,
    index: int,
    mode: int,
    rounds: int,
) -> bytes:
    count = _block_plain_size(mode)
    if len(block) != count:
        raise ValueError("v5 cifra solo bloques internos completos")
    domain = _block_domain(key, nonce, diversifier, chain, index, mode)
    determinant = _pack_digits(
        _encode_vigenere_digits(block, key, domain, index * count, mode), mode
    )
    seed = _matrix_seed_v5(key, domain, chain, index, mode, 32)
    _, _, _, d, _ = _matrix_coordinate_from_determinant(determinant, seed, 32)
    return _veil_permute(d.to_bytes(32, "big"), key, domain, index, mode, rounds)


def _stored_coordinate_to_block(
    coordinate: bytes,
    key: bytes,
    nonce: bytes,
    diversifier: bytes,
    chain: bytes,
    index: int,
    mode: int,
    rounds: int,
) -> bytes:
    count = _block_plain_size(mode)
    if len(coordinate) != 32:
        raise FormatError("El bloque AMPC tiene una longitud inválida.")
    domain = _block_domain(key, nonce, diversifier, chain, index, mode)
    d = int.from_bytes(
        _veil_invert(coordinate, key, domain, index, mode, rounds), "big"
    )
    determinant = _recover_determinant_from_coordinate(
        d, _matrix_seed_v5(key, domain, chain, index, mode, 32), 32
    )
    return _decode_vigenere_digits(
        _unpack_digits(determinant, count, mode), key, domain, index * count, mode
    )


def _validate(
    data: BytesLike,
    key: BytesLike,
    nonce: BytesLike,
    diversifier: BytesLike,
    mode: int,
    rounds: int,
    inverse: bool = False,
) -> tuple[bytes, bytes, bytes, bytes]:
    if type(mode) is not int or mode not in (1, 2):
        raise ValidationError("Modo AMPC no admitido.")
    if type(rounds) is not int or not 4 <= rounds <= 64:
        raise ValidationError("Las rondas deben ser un entero entre 4 y 64.")
    limit = (
        (MAX_INNER_BYTES // _block_plain_size(mode) * 32)
        if inverse
        else MAX_INNER_BYTES
    )
    converted = []
    for label, value, maximum in (
        ("datos", data, limit),
        ("clave", key, 32),
        ("nonce", nonce, 16),
        ("diversificador", diversifier, 32),
    ):
        if not isinstance(value, (bytes, bytearray, memoryview)):
            raise ValidationError(f"{label}: se requieren bytes.")
        try:
            if type(value) is bytes:
                if len(value) <= maximum:
                    converted.append(value)
                    continue
            else:
                with memoryview(value) as view:
                    if view.nbytes <= maximum:
                        converted.append(view.tobytes())
                        continue
        except (TypeError, ValueError, BufferError) as exc:
            raise ValidationError("La vista de memoria no es válida.") from exc
        if label == "datos":
            raise ResourceLimitError(
                "El fragmento AMPC supera el presupuesto de 16 MiB originales."
            )
        raise ValidationError("Longitud de clave, nonce o diversificador incorrecta.")
    data, key, nonce, diversifier = converted
    # Recheck the owned copies before passing lengths/pointers to C.
    if len(data) > limit:
        raise ResourceLimitError("El fragmento AMPC supera el presupuesto.")
    if len(key) != 32 or len(nonce) != 16 or len(diversifier) != 32:
        raise ValidationError("Longitud de clave, nonce o diversificador incorrecta.")
    block = 32 if inverse else _block_plain_size(mode)
    if len(data) % block or (inverse and not data):
        raise FormatError("El contenido AMPC no está alineado a bloques completos.")
    return data, key, nonce, diversifier


def encrypt_inner_python(
    data: BytesLike,
    key: BytesLike,
    nonce: BytesLike,
    diversifier: BytesLike,
    mode: int = 1,
    rounds: int = 12,
    *,
    cancel_check: CancelCheck = None,
    observe: Observe = None,
) -> bytes:
    data, key, nonce, diversifier = _validate(
        data, key, nonce, diversifier, mode, rounds
    )
    if cancel_check:
        cancel_check()
    block_size = _block_plain_size(mode)
    out = bytearray(len(data) // block_size * 32)
    chain = _initial_chain(key, nonce, diversifier, mode, rounds)
    for index, offset in enumerate(range(0, len(data), block_size)):
        coordinate = _block_to_stored_coordinate(
            data[offset : offset + block_size],
            key,
            nonce,
            diversifier,
            chain,
            index,
            mode,
            rounds,
        )
        out[index * 32 : (index + 1) * 32] = coordinate
        chain = _advance_chain(key, chain, coordinate, index)
        if observe:
            observe(coordinate)
        if cancel_check:
            cancel_check()
    return bytes(out)


def decrypt_inner_python(
    data: BytesLike,
    key: BytesLike,
    nonce: BytesLike,
    diversifier: BytesLike,
    mode: int = 1,
    rounds: int = 12,
    *,
    cancel_check: CancelCheck = None,
    observe: Observe = None,
) -> bytes:
    data, key, nonce, diversifier = _validate(
        data, key, nonce, diversifier, mode, rounds, True
    )
    if cancel_check:
        cancel_check()
    block_size = _block_plain_size(mode)
    out = bytearray(len(data) // 32 * block_size)
    chain = _initial_chain(key, nonce, diversifier, mode, rounds)
    for index, offset in enumerate(range(0, len(data), 32)):
        coordinate = data[offset : offset + 32]
        block = _stored_coordinate_to_block(
            coordinate, key, nonce, diversifier, chain, index, mode, rounds
        )
        out[index * block_size : (index + 1) * block_size] = block
        chain = _advance_chain(key, chain, coordinate, index)
        if observe:
            observe(block)
        if cancel_check:
            cancel_check()
    return bytes(out)


def _native_transform(
    data: BytesLike,
    key: BytesLike,
    nonce: BytesLike,
    diversifier: BytesLike,
    mode: int,
    rounds: int,
    inverse: bool,
    cancel_check: CancelCheck,
    observe: Observe = None,
) -> bytes:
    data, key, nonce, diversifier = _validate(
        data, key, nonce, diversifier, mode, rounds, inverse
    )
    if cancel_check:
        cancel_check()
    if not data:
        return b""
    library = _native
    if library is None:
        raise AMPCError("El acelerador no está disponible.")
    block_size = _block_plain_size(mode)
    incoming, outgoing = (32, block_size) if inverse else (block_size, 32)
    count = len(data) // incoming
    source = ctypes.create_string_buffer(data, len(data))
    target = ctypes.create_string_buffer(count * outgoing)
    chain = ctypes.create_string_buffer(
        _initial_chain(key, nonce, diversifier, mode, rounds), 32
    )
    try:
        for first in range(0, count, _NATIVE_BATCH_BLOCKS):
            blocks = min(_NATIVE_BATCH_BLOCKS, count - first)
            status = library.ampc_transform(
                ctypes.byref(source, first * incoming),
                blocks * incoming,
                ctypes.byref(target, first * outgoing),
                blocks * outgoing,
                key,
                nonce,
                diversifier,
                mode,
                rounds,
                int(inverse),
                first,
                chain,
            )
            if status == 2:
                raise AuthenticationError("El bloque AMPC no se puede recuperar.")
            if status:
                raise AMPCError("El acelerador AMPC no pudo completar la operación.")
            if observe:
                observe(ctypes.string_at(ctypes.addressof(target) + first * outgoing, blocks * outgoing))
            if cancel_check:
                cancel_check()
        return target.raw
    finally:
        for buffer in (source, target, chain):
            ctypes.memset(buffer, 0, ctypes.sizeof(buffer))


def encrypt_inner(
    data: BytesLike,
    key: BytesLike,
    nonce: BytesLike,
    diversifier: BytesLike,
    mode: int = 1,
    rounds: int = 12,
    *,
    cancel_check: CancelCheck = None,
    observe: Observe = None,
) -> bytes:
    """Transform complete blocks inside an authenticated container.

    The raw transform is deterministic. A repeated key, nonce and diversifier
    with the same mode and round count preserves identical block prefixes.
    For file encryption, use the protected container, which generates a fresh
    context, derives record keys and authenticates the ciphertext.
    """
    if _native is not None:
        return _native_transform(
            data, key, nonce, diversifier, mode, rounds, False, cancel_check, observe
        )
    return encrypt_inner_python(
        data, key, nonce, diversifier, mode, rounds, cancel_check=cancel_check, observe=observe
    )


def decrypt_inner(
    data: BytesLike,
    key: BytesLike,
    nonce: BytesLike,
    diversifier: BytesLike,
    mode: int = 1,
    rounds: int = 12,
    *,
    cancel_check: CancelCheck = None,
    observe: Observe = None,
) -> bytes:
    if _native is not None:
        return _native_transform(
            data, key, nonce, diversifier, mode, rounds, True, cancel_check, observe
        )
    return decrypt_inner_python(
        data, key, nonce, diversifier, mode, rounds, cancel_check=cancel_check, observe=observe
    )


def backend_info() -> BackendInfo:
    return {
        "backend": "native-openssl" if _native is not None else "python",
        "native_available": _native is not None,
        "detail": "Núcleo AMPC v5 equivalente, acelerado con C/OpenSSL."
        if _native is not None
        else _native_reason,
    }


def explain_block(
    block: BytesLike,
    key: BytesLike,
    nonce: BytesLike,
    diversifier: BytesLike,
    mode: int = 1,
    rounds: int = 12,
) -> BlockExplanation:
    try:
        block, key, nonce, diversifier = _validate(
            block, key, nonce, diversifier, mode, rounds
        )
    except FormatError as exc:
        raise ValidationError(
            "La explicación requiere exactamente un bloque completo."
        ) from exc
    if len(block) != _block_plain_size(mode):
        raise ValidationError("La explicación requiere exactamente un bloque completo.")
    chain = _initial_chain(key, nonce, diversifier, mode, rounds)
    domain = _block_domain(key, nonce, diversifier, chain, 0, mode)
    digits = _encode_vigenere_digits(block, key, domain, 0, mode)
    determinant = _pack_digits(digits, mode)
    seed = _matrix_seed_v5(key, domain, chain, 0, mode, 32)
    a, b, c, d, modulus = _matrix_coordinate_from_determinant(determinant, seed, 32)
    return {
        "mode": mode,
        "block_bytes": len(block),
        "digits": digits,
        "determinant": determinant,
        "matrix": [a, b, c, d],
        "modulus": modulus,
        "recovered_determinant": _recover_determinant_from_coordinate(d, seed, 32),
        "stored_coordinate_hex": _veil_permute(
            d.to_bytes(32, "big"), key, domain, 0, mode, rounds
        ).hex(),
    }


def _load_native() -> None:
    global _native, _native_reason
    filename = (
        "ampc_native_win64.dll"
        if sys.platform == "win32"
        else "libampc_native.dylib"
        if sys.platform == "darwin"
        else "libampc_native.so"
    )
    path = Path(__file__).with_name("_native") / filename
    if not path.is_file():
        return
    try:
        if sys.platform == "win32":
            # Search the library's own directory and Windows system libraries only.
            lib = ctypes.CDLL(str(path), winmode=0x100 | 0x800)
        else:
            lib = ctypes.CDLL(str(path))
        lib.ampc_abi_version.argtypes = []
        lib.ampc_abi_version.restype = ctypes.c_int
        if lib.ampc_abi_version() != 1:
            raise RuntimeError("native ABI mismatch")
        lib.ampc_self_test.argtypes = []
        lib.ampc_self_test.restype = ctypes.c_int
        if lib.ampc_self_test() != 1:
            raise RuntimeError("HMAC self-test failed")
        lib.ampc_transform.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_uint64,
            ctypes.c_void_p,
        ]
        lib.ampc_transform.restype = ctypes.c_int
        _native = lib
        key, nonce, div = bytes(range(32)), bytes(range(16)), bytes(range(32, 64))
        for mode, count in ((1, 28), (2, 32)):
            plain = bytes((i * 37 + 11) % 256 for i in range(count))
            expected = encrypt_inner_python(plain, key, nonce, div, mode)
            if (
                _native_transform(plain, key, nonce, div, mode, 12, False, None)
                != expected
            ):
                raise RuntimeError("native equivalence failed")
            if (
                _native_transform(expected, key, nonce, div, mode, 12, True, None)
                != plain
            ):
                raise RuntimeError("native inverse failed")
    except (OSError, AttributeError, RuntimeError, AMPCError):
        _native = None
        _native_reason = (
            "Acelerador no disponible o autocomprobación fallida; se utiliza Python."
        )


_load_native()
