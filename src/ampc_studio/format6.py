"""AMPCPRO6 with a whole-file permutation and two authenticators."""

from __future__ import annotations

import binascii
import hashlib
import hmac
import secrets
import struct
import tempfile
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, BinaryIO, Protocol

from . import wide
from .algorithm import decrypt_inner, encrypt_inner
from .errors import AuthenticationError, FormatError, ResourceLimitError, ValidationError
from .safeio import AtomicOutput, check_free_space, private_workspace, remove_workspace
from .sealed import WorkingKey

if TYPE_CHECKING:
    from .trace import JobTrace

MAGIC = b"AMPCPRO6"
HEADER = struct.Struct(">8sBBBBI16s16s32sI")
LENGTH = struct.Struct(">Q")
INNER = struct.Struct(">4sBBHQ")
MANIFEST = struct.Struct(">QQ32s")
MAX_PLAINTEXT_BYTES = 1024 * 1024 * 1024
MAX_CONTAINER_BYTES = 2 * MAX_PLAINTEXT_BYTES
DEFAULT_CHUNK_SIZE = 65536
CHUNK_SIZES = (4096, 16384, 65536, 262144)
AMPC_MODE = 1
SECURITY_IDS = (3, AMPC_MODE, 4)
BLOCK_BYTES = 28
HEADER_TAG_BYTES = 32
TAG_BYTES = 64
HIDDEN_PAD_BYTES = 256
PREFIX_BYTES = HEADER.size + HEADER_TAG_BYTES + LENGTH.size
ENVELOPE_OVERHEAD = PREFIX_BYTES + 2 * TAG_BYTES
_DOMAIN = b"AMPC6/qIND/"
ROUNDS = 12
AUTH_ERROR = "La clave de recuperación es incorrecta o el archivo está dañado."
CancelCheck = Callable[[], None] | None
Progress = Callable[[int, int], None] | None
Stage = Callable[[str, int | None], None] | None


class ByteSource(Protocol):
    def read(self, count: int = -1, /) -> bytes: ...


class ByteSink(Protocol):
    def write(self, data: bytes | bytearray | memoryview) -> int: ...


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class RecoveryKey:
    """An OS-generated credential for encryption. Save text before encrypting."""

    text: str = field(init=False, default_factory=lambda: secrets.token_hex(32))


def require_recovery_key(key: RecoveryKey) -> None:
    if type(key) is not RecoveryKey:
        raise ValidationError("Para cifrar necesitas una clave de recuperación generada por AMPC.")


@dataclass(frozen=True)
class HeaderInfo:
    chunk_size: int
    salt: bytes
    nonce: bytes
    diversifier: bytes

    def cipher_length(self, payload: int) -> int:
        return _coordinate_length(payload)

    def metadata(self) -> dict:
        return {
            "format": "AMPCPRO6",
            "version": 6,
            "rounds": ROUNDS,
            "protection": "Feistel de archivo (7 rondas) + HMAC-SHA-512",
            "chunk_size": self.chunk_size,
            "authenticated": False,
            "warnings": ["La autenticidad de la cabecera requiere la clave de recuperación."],
        }


def _decode_key(text: str | bytes) -> bytes:
    error = "La clave de recuperación debe tener 64 caracteres hexadecimales."
    if not isinstance(text, (str, bytes)) or len(text) != 64:
        raise ValidationError(error)
    try:
        return binascii.unhexlify(text)
    except (ValueError, binascii.Error) as exc:
        raise ValidationError(error) from exc


def _check(cancel_check: CancelCheck) -> None:
    if cancel_check is not None:
        cancel_check()


def _parse_header(raw: bytes) -> HeaderInfo:
    if len(raw) != HEADER.size:
        raise FormatError("La cabecera AMPC está incompleta.")
    magic, version, protection, mode, kdf_id, chunk, salt, nonce, diversifier, reserved = HEADER.unpack(raw)
    if (
        magic != MAGIC
        or version != 6
        or chunk not in CHUNK_SIZES
        or reserved != 0
    ):
        raise FormatError("El archivo no tiene una cabecera AMPCPRO6 válida.")
    if (protection, mode, kdf_id) != SECURITY_IDS:
        raise FormatError("Este archivo AMPCPRO6 usa una configuración incompatible con esta edición.")
    return HeaderInfo(chunk, salt, nonce, diversifier)


def inspect_header(data: bytes) -> dict:
    return _parse_header(data[: HEADER.size]).metadata()


@dataclass(frozen=True, repr=False)
class _Keys:
    inner: bytes
    wide: bytes
    header: bytes
    content: bytes
    envelope: bytes


def _mac(key: bytes, data: bytes) -> bytes:
    return hmac.digest(key, data, "sha512")


def _derive_keys(text: str | bytes, header: bytes) -> _Keys:
    secret = _decode_key(text)
    inner, mixed, header_key, content, envelope = (
        _mac(secret, _DOMAIN + b"key/" + label + header)
        for label in (b"I", b"W", b"H", b"M", b"V")
    )
    return _Keys(inner[:32], mixed, header_key, content, envelope)


def _header_tag(key: bytes, header: bytes) -> bytes:
    return _mac(key, _DOMAIN + b"header" + header)[:HEADER_TAG_BYTES]


def _content_mac(key: bytes) -> hmac.HMAC:
    return hmac.new(key, _DOMAIN + b"content", "sha512")


def _envelope_mac(key: bytes, prefix: bytes) -> hmac.HMAC:
    return hmac.new(key, _DOMAIN + b"envelope" + prefix, "sha512")


def _frame_key(inner_key: bytes, sequence: int) -> bytes:
    return _mac(inner_key, _DOMAIN + b"frame" + LENGTH.pack(sequence))[:32]


def _coordinate_length(payload: int) -> int:
    return ((INNER.size + payload + BLOCK_BYTES - 1) // BLOCK_BYTES) * 32


def _read_exact(source: ByteSource, count: int) -> bytes:
    result = bytearray()
    while len(result) < count:
        remaining = count - len(result)
        part = source.read(remaining)
        if not isinstance(part, (bytes, bytearray)) or len(part) > remaining:
            raise OSError("El lector devolvió una cantidad de bytes inválida.")
        if not part:
            raise FormatError("El archivo AMPCPRO6 está truncado.")
        result.extend(part)
    return bytes(result)


def _read_chunk(source: ByteSource, count: int) -> bytes:
    result = bytearray()
    while len(result) < count:
        remaining = count - len(result)
        part = source.read(remaining)
        if not isinstance(part, (bytes, bytearray)) or len(part) > remaining:
            raise OSError("El lector devolvió una cantidad de bytes inválida.")
        if not part:
            break
        result.extend(part)
    return bytes(result)


def _write_all(destination: ByteSink, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = destination.write(view)
        if type(written) is not int or written <= 0 or written > len(view):
            raise OSError("No se pudo completar la escritura.")
        view = view[written:]


def _validate_resources(total_bytes: int, max_plaintext_bytes: int, *, encrypting: bool) -> None:
    """An API caller may lower global budgets, but cannot disable their bounds."""
    if (
        type(total_bytes) is not int
        or type(max_plaintext_bytes) is not int
        or total_bytes < 0
        or max_plaintext_bytes < 0
    ):
        raise ValidationError("Los límites de bytes deben ser enteros no negativos.")
    if max_plaintext_bytes > MAX_PLAINTEXT_BYTES:
        raise ResourceLimitError("El presupuesto supera el límite global de contenido.")
    input_limit = max_plaintext_bytes if encrypting else MAX_CONTAINER_BYTES
    if total_bytes > input_limit:
        raise ResourceLimitError("El archivo supera el límite de la operación.")


def _encode_record(
    payload: bytes,
    kind: int,
    sequence: int,
    info: HeaderInfo,
    keys: _Keys,
    cancel_check: CancelCheck,
    stage: Stage = None,
    trace: JobTrace | None = None,
    offset: int = 0,
) -> bytes:
    if stage and kind == 1:
        stage("prepare", sequence + 1)
    body = INNER.pack(b"REC6", kind, 0, 0, len(payload)) + payload
    body += secrets.token_bytes((-len(body)) % BLOCK_BYTES)
    frame_key = _frame_key(keys.inner, sequence)
    if stage and kind == 1:
        stage("transform", sequence + 1)
    observe = trace.record(frame_key, offset, body=body) if trace else None
    transformed = encrypt_inner(
        body, frame_key, info.nonce, info.diversifier, AMPC_MODE, ROUNDS,
        cancel_check=cancel_check, observe=observe,
    )
    return LENGTH.pack(len(transformed)) + transformed


def container_size_for(size: int, *, chunk_size: int = DEFAULT_CHUNK_SIZE) -> int:
    """Exact v6 size for a known input length, without performing any encryption."""
    if type(size) is not int or size < 0 or chunk_size not in CHUNK_SIZES:
        raise ValidationError("Tamaño o configuración del contenedor no válidos.")
    def record_size(payload: int) -> int:
        return LENGTH.size + _coordinate_length(payload)
    full, last = divmod(size, chunk_size)
    return (ENVELOPE_OVERHEAD + full * record_size(chunk_size)
            + (record_size(last) if last else 0) + record_size(MANIFEST.size) + HIDDEN_PAD_BYTES)


@contextmanager
def _working_file(required: int) -> Iterator[BinaryIO]:
    directory = private_workspace()
    try:
        check_free_space(directory, required)
        with AtomicOutput(directory / "body") as output:
            yield output.file
    finally:
        remove_workspace(directory)


def _blocks(source: ByteSource, size: int, cancel_check: CancelCheck) -> Iterator[bytes]:
    for _, count in wide.slices(size):
        _check(cancel_check)
        yield _read_exact(source, count)


def _mix(
    work: BinaryIO, size: int, key: bytes, *, inverse: bool,
    cancel_check: CancelCheck, stage: Stage, trace: JobTrace | None,
) -> None:
    phase = "unmix" if inverse else "mix"
    if trace:
        trace.size = size
    wide.permute(
        work, size, key, inverse=inverse, cancel_check=cancel_check,
        on_round=(lambda number: stage(phase, number)) if stage else None,
        observe=trace.round_mix if trace else None,
    )


def encrypt_stream(
    source: ByteSource,
    destination: ByteSink,
    key: RecoveryKey,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    total_bytes: int = 0,
    progress: Progress = None,
    stage: Stage = None,
    cancel_check: CancelCheck = None,
    max_plaintext_bytes: int = MAX_PLAINTEXT_BYTES,
    trace: JobTrace | None = None,
) -> dict:
    _validate_resources(total_bytes, max_plaintext_bytes, encrypting=True)
    require_recovery_key(key)
    if type(chunk_size) is not int or chunk_size not in CHUNK_SIZES:
        raise ValidationError("Tamaño de fragmento no admitido.")
    if stage:
        stage("header", None)
    _check(cancel_check)
    header = HEADER.pack(
        MAGIC, 6, *SECURITY_IDS, chunk_size,
        secrets.token_bytes(16), secrets.token_bytes(16), secrets.token_bytes(32), 0,
    )
    info = _parse_header(header)
    if trace:
        trace.start(info)
    if progress:
        progress(0, total_bytes)
    if stage:
        stage("derive", None)
    keys = _derive_keys(key.text, header)
    _check(cancel_check)
    total = sequence = 0
    digest = hashlib.sha256()
    content = _content_mac(keys.content)
    work_bytes = container_size_for(total_bytes, chunk_size=chunk_size) - ENVELOPE_OVERHEAD
    with _working_file(work_bytes) as work:
        while True:
            _check(cancel_check)
            chunk = _read_chunk(source, chunk_size)
            if not chunk:
                break
            if total + len(chunk) > max_plaintext_bytes:
                raise ResourceLimitError("El archivo supera el límite de cifrado.")
            _write_all(work, _encode_record(chunk, 1, sequence, info, keys, cancel_check, stage, trace, work.tell()))
            digest.update(chunk)
            content.update(chunk)
            total += len(chunk)
            sequence += 1
            if progress:
                progress(total, total_bytes or total)
        if stage:
            stage("manifest", None)
        manifest = MANIFEST.pack(total, sequence, digest.digest())
        _write_all(work, _encode_record(manifest, 2, sequence, info, keys, cancel_check, offset=work.tell(), trace=trace))
        _write_all(work, secrets.token_bytes(HIDDEN_PAD_BYTES))
        size = work.tell()
        _mix(work, size, keys.wide, inverse=False, cancel_check=cancel_check, stage=stage, trace=trace)
        if stage:
            stage("seal", None)
        prefix = header + _header_tag(keys.header, header) + LENGTH.pack(size)
        content.update(prefix)
        envelope = _envelope_mac(keys.envelope, prefix)
        _check(cancel_check)
        _write_all(destination, prefix)
        for offset in (size // 2, 0):
            work.seek(offset)
            for block in _blocks(work, size // 2, cancel_check):
                content.update(block)
                envelope.update(block)
                _write_all(destination, block)
        content.update(LENGTH.pack(total))
        tag = content.digest()
        envelope.update(tag)
        _check(cancel_check)
        _write_all(destination, tag + envelope.digest())
        if trace:
            trace.seal(prefix, tag, envelope.digest())
    return _result(info, total, ENVELOPE_OVERHEAD + size, sequence)


def _result(info: HeaderInfo, input_bytes: int, output_bytes: int, records: int) -> dict:
    result = info.metadata()
    result.update(input_bytes=input_bytes, output_bytes=output_bytes, authenticated=True, data_records=records, warnings=[])
    return result


def _read_envelope(
    source: BinaryIO, work: BinaryIO, snapshot: ByteSink | None, size: int,
    envelope: hmac.HMAC, cancel_check: CancelCheck,
) -> bytes:
    # Place the logical first half at the higher offset so the inverse ends at offset zero.
    for offset in (size // 2, 0):
        work.seek(offset)
        for block in _blocks(source, size // 2, cancel_check):
            envelope.update(block)
            _write_all(work, block)
            if snapshot is not None:
                _write_all(snapshot, block)
    tag = _read_exact(source, TAG_BYTES)
    supplied = _read_exact(source, TAG_BYTES)
    if source.read(1):
        raise FormatError("Hay datos después de las etiquetas finales.")
    envelope.update(tag)
    if not hmac.compare_digest(envelope.digest(), supplied):
        raise AuthenticationError(AUTH_ERROR)
    return tag


def decrypt_stream(
    source: BinaryIO,
    destination: ByteSink,
    password: str | bytes,
    *,
    total_bytes: int = 0,
    progress: Progress = None,
    stage: Stage = None,
    cancel_check: CancelCheck = None,
    max_plaintext_bytes: int = MAX_PLAINTEXT_BYTES,
    trace: JobTrace | None = None,
) -> dict:
    _validate_resources(total_bytes, max_plaintext_bytes, encrypting=False)
    _check(cancel_check)
    if stage:
        stage("header", None)
    header = _read_exact(source, HEADER.size)
    info = _parse_header(header)
    header_tag = _read_exact(source, HEADER_TAG_BYTES)
    if trace:
        trace.start(info)
    if progress:
        progress(0, total_bytes)
    if stage:
        stage("derive", None)
    keys = _derive_keys(password, header)
    _check(cancel_check)
    if not hmac.compare_digest(header_tag, _header_tag(keys.header, header)):
        raise AuthenticationError(AUTH_ERROR)
    packed_size = _read_exact(source, LENGTH.size)
    size, = LENGTH.unpack(packed_size)
    minimum = container_size_for(0) - ENVELOPE_OVERHEAD
    if size < minimum or size % LENGTH.size:
        raise FormatError("Longitud global del contenedor inválida.")
    if (
        size + ENVELOPE_OVERHEAD > MAX_CONTAINER_BYTES
        or size + ENVELOPE_OVERHEAD > container_size_for(max_plaintext_bytes, chunk_size=info.chunk_size)
    ):
        raise ResourceLimitError("El contenedor supera el límite de lectura.")
    prefix = header + header_tag + packed_size
    if stage:
        stage("authenticate", None)
    with ExitStack() as stack:
        seekable = getattr(source, "seekable", lambda: False)()
        start = source.tell() if seekable else 0
        # The second pass needs only authenticated ciphertext, including when reading a pipe.
        snapshot = None if seekable else stack.enter_context(tempfile.SpooledTemporaryFile(max_size=1 << 20))
        work = stack.enter_context(_working_file(size))
        envelope = _envelope_mac(keys.envelope, prefix)
        tag = _read_envelope(source, work, snapshot, size, envelope, cancel_check)
        _mix(work, size, keys.wide, inverse=True, cancel_check=cancel_check, stage=stage, trace=trace)
        content = _content_mac(keys.content)
        working_key = WorkingKey()
        total, records = _recover_records(
            work, working_key, size - HIDDEN_PAD_BYTES, info, keys, content, stage, cancel_check, max_plaintext_bytes, trace,
            progress, total_bytes or size + ENVELOPE_OVERHEAD,
        )
        if stage:
            stage("authenticate_content", None)
        encoded = source if snapshot is None else snapshot
        encoded.seek(start)
        content.update(prefix)
        # A seekable caller owns the source and may change Y between passes.
        # Bind the reread to the very envelope that supplied the decoded records.
        reread = _envelope_mac(keys.envelope, prefix) if snapshot is None else None
        for block in _blocks(encoded, size, cancel_check):
            content.update(block)
            if reread is not None:
                reread.update(block)
        if reread is not None:
            reread.update(tag)
            if not hmac.compare_digest(reread.digest(), envelope.digest()):
                raise AuthenticationError(AUTH_ERROR)
        content.update(LENGTH.pack(total))
        if not hmac.compare_digest(content.digest(), tag):
            raise AuthenticationError(AUTH_ERROR)
        if trace:
            trace.seal(prefix, tag, envelope.digest())
        work.seek(0)
        position = 0
        for block in _blocks(work, total, cancel_check):
            _write_all(destination, working_key.apply(position, block))
            position += len(block)
        _check(cancel_check)
    consumed = size + ENVELOPE_OVERHEAD
    if progress:
        progress(consumed, total_bytes or consumed)
    return _result(info, consumed, total, records)


def _recover_records(
    work: BinaryIO, working_key: WorkingKey, size: int, info: HeaderInfo, keys: _Keys, content: hmac.HMAC,
    stage: Stage, cancel_check: CancelCheck, max_plaintext_bytes: int, trace: JobTrace | None,
    progress: Progress, total_bytes: int,
) -> tuple[int, int]:
    """Recover into the earlier offsets of the private file, behind the read cursor."""
    total = sequence = cursor = 0
    digest = hashlib.sha256()
    short_record = False
    maximum = info.cipher_length(max(info.chunk_size, MANIFEST.size))
    while size - cursor >= LENGTH.size:
        _check(cancel_check)
        work.seek(cursor)
        count, = LENGTH.unpack(_read_exact(work, LENGTH.size))
        if count < 32 or count > maximum or count % 32 or cursor + LENGTH.size + count > size:
            raise FormatError("Longitud interna de registro inválida.")
        offset = cursor
        transformed = _read_exact(work, count)
        cursor = work.tell()
        frame_key = _frame_key(keys.inner, sequence)
        if stage:
            stage("inverse", sequence + 1)
        observe = trace.record(frame_key, offset, coordinates=transformed) if trace else None
        body = decrypt_inner(
            transformed, frame_key, info.nonce, info.diversifier, AMPC_MODE, ROUNDS,
            cancel_check=cancel_check, observe=observe,
        )
        magic, kind, codec, reserved, length = INNER.unpack_from(body)
        if magic != b"REC6" or kind not in (1, 2) or codec != 0 or reserved != 0:
            raise FormatError("Metadatos internos de registro inválidos.")
        if length > max(info.chunk_size, MANIFEST.size) or count != info.cipher_length(length):
            raise FormatError("La longitud interna del registro no es canónica.")
        payload = body[INNER.size : INNER.size + length]
        if kind == 2:
            if stage:
                stage("manifest", None)
            if length != MANIFEST.size or cursor != size:
                raise FormatError("El manifiesto final debe cerrar el contenido interno.")
            declared_size, declared_count, declared_hash = MANIFEST.unpack(payload)
            if (
                declared_size != total
                or declared_count != sequence
                or not hmac.compare_digest(declared_hash, digest.digest())
            ):
                raise AuthenticationError("El manifiesto final no coincide con los datos recuperados.")
            return total, sequence
        if short_record or not payload or length > info.chunk_size:
            raise FormatError("La distribución de fragmentos del archivo es inválida.")
        if total + length > max_plaintext_bytes:
            raise ResourceLimitError("El contenido supera el límite de descifrado.")
        work.seek(total)
        _write_all(work, working_key.apply(total, payload))
        digest.update(payload)
        content.update(payload)
        total += length
        sequence += 1
        short_record = length < info.chunk_size
        if progress:
            progress(PREFIX_BYTES + cursor, total_bytes)
    raise FormatError("Falta el manifiesto final.")
