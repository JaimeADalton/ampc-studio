"""Verify AMPCPRO6 with an independent, in-memory reader and synthetic fixtures."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import struct
import tempfile
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

from ampc_studio import algorithm, format6, service, wide
from ampc_studio.errors import AuthenticationError, FormatError, ResourceLimitError, ValidationError

RECOVERY_KEY = format6.RecoveryKey()
PASSWORD = RECOVERY_KEY.text
WRONG_PASSWORD = "0" * 64
HEADER = struct.Struct(">8sBBBBI16s16s32sI")
BODY = struct.Struct(">4sBBHQ")


def independent_keys(password: str, header: bytes) -> list[bytes]:
    raw = bytes.fromhex(password)
    keys = [hmac.new(raw, b"AMPC6/qIND/key/" + label + header, hashlib.sha512).digest()
            for label in (b"I", b"W", b"H", b"M", b"V")]
    keys[0] = keys[0][:32]
    return keys


def reference_feistel(data: bytes, key: bytes, *, inverse: bool = False) -> bytes:
    """Direct Feistel equations on logical halves, independent of file layout."""
    half = len(data) // 2

    def add_mask(value: bytes, other: bytes, number: int) -> bytes:
        template = hmac.new(key, b"AMPC6/qIND/round" + struct.pack(">QB", half, number) + other, hashlib.sha512)
        mask = []
        for index in range((half + 63) // 64):
            step = template.copy()
            step.update(index.to_bytes(8, "big"))
            mask.append(step.digest())
        return bytes(a ^ b for a, b in zip(value, b"".join(mask)[:half], strict=True))

    left, right = data[:half], data[half:]
    if inverse:
        for step in (6, 5, 4, 3, 2, 1, 0):
            left, right = add_mask(right, left, step), left
    else:
        for step in range(7):
            left, right = right, add_mask(left, right, step)
    return left + right


def independent_decode(blob: bytes, known: bytes, *, expected_chunk: int = 65536) -> int:
    header = blob[:84]
    magic, version, protection, mode, kdf, chunk, _salt, nonce, diversifier, reserved = HEADER.unpack(header)
    if (magic, version, protection, mode, kdf, reserved) != (b"AMPCPRO6", 6, 3, 1, 4, 0) or chunk != expected_chunk:
        raise RuntimeError("La escritura cambió la política fija de AMPCPRO6.")
    inner, mixed, auth, content, envelope = independent_keys(PASSWORD, header)
    length = int.from_bytes(blob[116:124], "big")
    if len(blob) != 252 + length:
        raise RuntimeError("La longitud global no coincide con el cuerpo.")
    if blob[84:116] != hmac.new(auth, b"AMPC6/qIND/header" + header, hashlib.sha512).digest()[:32]:
        raise RuntimeError("La autenticación independiente de la cabecera falló.")
    if blob[-64:] != hmac.new(envelope, b"AMPC6/qIND/envelope" + blob[:-64], hashlib.sha512).digest():
        raise RuntimeError("La autenticación independiente de la envoltura falló.")

    raw = reference_feistel(blob[124:-128], mixed, inverse=True)[:-256]
    sequence, offset = 0, 0
    recovered = bytearray()
    while offset < len(raw):
        size = int.from_bytes(raw[offset:offset + 8], "big")
        frame = raw[offset + 8:offset + 8 + size]
        if len(frame) != size or size < 32 or size % 32:
            raise RuntimeError("Longitud incorrecta en el registro interno.")
        key = hmac.digest(inner, b"AMPC6/qIND/frame" + sequence.to_bytes(8, "big"), "sha512")[:32]
        body = algorithm.decrypt_inner(frame, key, nonce, diversifier, 1, 12)
        inner_magic, kind, codec, reserved, length = BODY.unpack_from(body)
        if (inner_magic, codec, reserved) != (b"REC6", 0, 0) or len(body) != ((16 + length + 27) // 28) * 28:
            raise RuntimeError("Gramática interna incorrecta.")
        payload = body[16:16 + length]
        offset += 8 + size
        if kind == 2:
            manifest = struct.pack(">QQ32s", len(known), sequence, hashlib.sha256(known).digest())
            if payload != manifest or recovered != known or offset != len(raw):
                raise RuntimeError("El manifiesto o la recuperación independiente no coinciden.")
            expected = hmac.digest(
                content, b"AMPC6/qIND/content" + known + blob[:-128] + len(known).to_bytes(8, "big"), "sha512",
            )
            if expected != blob[-128:-64]:
                raise RuntimeError("La etiqueta independiente de contenido no coincide.")
            return sequence + 1
        if kind != 1 or length != min(chunk, len(known) - len(recovered)) or length == 0:
            raise RuntimeError("Fragmento de datos fuera de la política canónica.")
        recovered.extend(payload)
        sequence += 1
    raise RuntimeError("El contenedor producido carece del manifiesto obligatorio.")


def damage_cases(blob: bytes, donor: bytes) -> dict[str, tuple[bytes, str]]:
    split = 124 + (len(blob) - 252) // 2
    cases = {
        "truncado_en_cuerpo": (blob[:split], PASSWORD),
        "truncado_en_etiqueta_final": (blob[:-1], PASSWORD),
        "mitades_intercambiadas": (blob[:124] + blob[split:-128] + blob[124:split] + blob[-128:], PASSWORD),
        "cuerpo_de_otro_archivo": (blob[:124] + donor[124:-128] + blob[-128:], PASSWORD),
        "sufijo_extra": (blob + b"x", PASSWORD),
        "clave_errónea": (blob, WRONG_PASSWORD),
    }
    for label, offset in {
        "parámetro_de_protección": 9,
        "sal": 16,
        "etiqueta_de_cabecera": 115,
        "longitud_global": 120,
        "primera_mitad": 124,
        "segunda_mitad": split,
        "etiqueta_de_contenido": len(blob) - 128,
        "sello_externo": len(blob) - 1,
    }.items():
        altered = bytearray(blob)
        altered[offset] ^= 0x80
        cases[label] = (bytes(altered), PASSWORD)
    return cases


def check_reference_vectors() -> list[str]:
    tag = bytes.fromhex(
        "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
        "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
    )
    if format6._mac(b"\x0b" * 20, b"Hi There") != tag:
        raise RuntimeError("HMAC-SHA-512 no coincide con el vector del RFC 4231.")
    data = hashlib.shake_256(b"AMPC Feistel reference data").digest(2 * (65536 + 20))
    key = bytes(range(64))
    expected = reference_feistel(data, key)
    working = BytesIO(data)
    wide.permute(working, len(data), key, inverse=False)
    half = len(data) // 2
    physical = working.getvalue()
    if physical[half:] + physical[:half] != expected or reference_feistel(expected, key, inverse=True) != data:
        raise RuntimeError("La permutación de archivo no coincide con la implementación de referencia.")
    wide.permute(working, len(data), key, inverse=True)
    if working.getvalue() != data:
        raise RuntimeError("La inversión de archivo no recuperó ambas mitades.")
    return ["RFC 4231, caso 1, HMAC-SHA-512", "Feistel independiente, dos mitades de 65 556 bytes"]


def check_credential_policy() -> dict:
    samples = [format6.RecoveryKey().text for _ in range(32)]
    if len(set(samples)) != len(samples) or any(len(text) != 64 or len(bytes.fromhex(text)) != 32 for text in samples):
        raise RuntimeError("Las claves de recuperación generadas no siguen la política de 32 bytes.")
    patterns = {"doce_caracteres_repetidos": "a" * 12, "hexadecimal_de_longitud_correcta": "0" * 64}
    for label, chosen in patterns.items():
        target = BytesIO()
        try:
            format6.encrypt_stream(BytesIO(b"prueba sintetica"), target, chosen)
        except ValidationError:
            if target.getvalue():
                raise RuntimeError(f"El rechazo {label!r} dejó una salida parcial.") from None
        else:
            raise RuntimeError(f"El escritor aceptó una credencial elegida {label!r}.")
    return {"bytes_per_generated_key": 32, "distinct_generated_samples": len(samples),
            "chosen_inputs_rejected_before_output": list(patterns)}


def seal(plain: bytes, *, chunk: int = 4096) -> bytes:
    destination = BytesIO()
    format6.encrypt_stream(BytesIO(plain), destination, RECOVERY_KEY, chunk_size=chunk)
    return destination.getvalue()


def compare_file_envelopes() -> dict:
    chunk = 4096
    marker = b"A long synthetic marker repeated across chunks."
    repeated = (marker * (chunk // len(marker) + 1))[:chunk]
    fixture_a = repeated * 2 + repeated[:19]
    fixture_b = b"\xFF" * len(fixture_a)
    inputs = [fixture_a] * 4 + [fixture_b] * 4 + [repeated * 2 + repeated[:n] for n in (13, 40)]
    blobs = []
    for known in inputs:
        blob = seal(known)
        independent_decode(blob, known, expected_chunk=chunk)
        if marker in blob or PASSWORD.encode() in blob:
            raise RuntimeError("Se encontró texto en claro de las muestras dentro del contenedor.")
        blobs.append(blob)
    lengths = {len(blob) for blob in blobs}
    contexts = {blob[16:80] for blob in blobs}
    prefixes = {blob[124:188] for blob in blobs}
    if len(lengths) != 1 or len(contexts) != len(blobs) or len(prefixes) != len(blobs):
        raise RuntimeError("Coincidencia criptográfica inesperada o estructura pública desigual.")
    with patch.object(format6, "secrets") as controlled:
        controlled.token_bytes.side_effect = bytes
        first = seal(repeated + b"A")
        second = seal(repeated + b"B")
    if first[:124] != second[:124] or first[124:188] == second[124:188]:
        raise RuntimeError("La regresión con monedas compartidas no pasó.")
    return {
        "file_count": len(inputs),
        "distinct_file_contexts": len(contexts),
        "distinct_64_byte_ciphertext_prefixes": len(prefixes),
        "public_container_bytes": next(iter(lengths)),
        "same_coins_regression": {
            "unchanged_plaintext_prefix_bytes": chunk,
            "changed_last_plaintext_byte": True,
            "same_serialized_prefix": first[:124] == second[:124],
            "same_first_64_ciphertext_bytes": first[124:188] == second[124:188],
        },
    }


def audit(workspace: Path) -> dict:
    source, sealed = workspace / "source", workspace / "file.ampc"
    bad, destination = workspace / "altered.ampc", workspace / "target"
    vectors, rejections = [], {}
    reference_vectors = check_reference_vectors()
    credential_policy = check_credential_policy()
    for size in (0, 1, 65535, 65536, 65537, 65537):
        known = hashlib.shake_256(b"AMPC independent container audit").digest(size)
        source.write_bytes(known)
        service.encrypt_file(source, sealed, RECOVERY_KEY, overwrite=True)
        blob = sealed.read_bytes()
        count = independent_decode(blob, known)
        service.decrypt_file(sealed, destination, PASSWORD, overwrite=True)
        if destination.read_bytes() != known:
            raise RuntimeError("El descifrado de producción no coincide con el verificador.")
        vectors.append({"bytes": size, "records": count, "sha256": hashlib.sha256(blob).hexdigest()})
    donor = seal(known, chunk=65536)
    for name, (payload, password) in damage_cases(blob, donor).items():
        bad.write_bytes(payload)
        marker = b"immutable regression fixture"
        destination.write_bytes(marker)
        try:
            service.decrypt_file(bad, destination, password, overwrite=True)
        except (AuthenticationError, FormatError, ResourceLimitError) as exc:
            rejections[name] = type(exc).__name__
        else:
            raise RuntimeError(f"Se aceptó el caso inválido {name!r}.")
        if destination.read_bytes() != marker or list(workspace.glob(".ampc-*.tmp")):
            raise RuntimeError(f"El rechazo {name!r} dejó una salida parcial.")
    return {
        "utc": datetime.now(UTC).isoformat(),
        "backend": algorithm.backend_info(),
        "reference_vectors": reference_vectors,
        "credential_policy": credential_policy,
        "vectors": vectors,
        "confidentiality_samples": compare_file_envelopes(),
        "rejected_preserving_destination": rejections,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    arguments = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ampc-wire-audit-") as directory:
        report = audit(Path(directory))
    arguments.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    written = len(report["vectors"]) + report["confidentiality_samples"]["file_count"]
    print(f"{written} contenedores y {len(report['rejected_preserving_destination'])} rechazos verificados.")


if __name__ == "__main__":
    main()
