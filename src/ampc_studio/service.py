"""Transactional public file operations for the recovered AMPCPRO6 format.

All plaintext produced by decryption stays in private staging storage until
the complete authenticated manifest and source stability checks succeed.
Verification uses a discard sink and never creates a plaintext file.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any, Protocol

from . import format6
from .errors import CancelledError
from .safeio import AtomicOutput, check_free_space, ensure_source_unchanged, open_source, select_output
from .sealed import SealedReader, SealedWriter, WorkingKey
from .trace import JobTrace

PathLike = str | os.PathLike[str]
Progress = Callable[[int, int], None] | None


class Cancellation(Protocol):
    """The subset of threading.Event used by the public service."""

    def is_set(self) -> bool: ...


class _DiscardSink:
    def write(self, data: bytes | bytearray | memoryview) -> int:
        return len(data)


def _cancel_check(cancel: Cancellation | None) -> Callable[[], None]:
    def check() -> None:
        if cancel is not None and cancel.is_set():
            raise CancelledError("La operación se ha cancelado; la salida no se publicó.")

    return check


def _result(
    metadata: dict[str, Any], operation: str, started: float, warnings: list[str] | None = None
) -> dict[str, Any]:
    result = dict(metadata)
    result["operation"] = operation
    result["elapsed_seconds"] = time.monotonic() - started
    result["warnings"] = list(metadata.get("warnings", [])) + list(warnings or [])
    return result


def encrypt_file(
    source: PathLike,
    destination: PathLike | None,
    key: format6.RecoveryKey,
    *,
    overwrite: bool = False,
    safe_location: bool = False,
    progress: Progress = None,
    stage: format6.Stage = None,
    trace: JobTrace | None = None,
    cancel: Cancellation | None = None,
    working_key: WorkingKey | None = None,
) -> dict[str, Any]:
    """Encrypt a regular file and atomically publish the complete container.

    With a working key, the source is a temporary copy sealed with it.
    """
    started = time.monotonic()
    format6.require_recovery_key(key)
    check = _cancel_check(cancel)
    check()
    destination, overwrite, warnings = select_output(source, destination, encrypting=True,
                                                     overwrite=overwrite, safe_location=safe_location)
    with (
        open_source(source, max_bytes=format6.MAX_PLAINTEXT_BYTES) as (opened, before),
        AtomicOutput(
            destination, source=source, source_identity=(before.st_dev, before.st_ino), overwrite=overwrite
        ) as output,
    ):
        check_free_space(output.path.parent, format6.container_size_for(before.st_size))
        metadata = format6.encrypt_stream(
            SealedReader(opened, working_key) if working_key else opened,
            output.file,
            key,
            total_bytes=before.st_size,
            progress=progress,
            stage=stage,
            trace=trace,
            cancel_check=check,
            max_plaintext_bytes=format6.MAX_PLAINTEXT_BYTES,
        )
        ensure_source_unchanged(opened, before)
        check()
        if stage:
            stage("publish", None)
        output.commit()
        metadata["destination"] = str(output.path)
        return _result(metadata, "encrypt", started, warnings + output.warnings)


def decrypt_file(
    source: PathLike,
    destination: PathLike | None,
    password: str | bytes,
    *,
    overwrite: bool = False,
    safe_location: bool = False,
    progress: Progress = None,
    stage: format6.Stage = None,
    trace: JobTrace | None = None,
    cancel: Cancellation | None = None,
    max_plaintext_bytes: int = format6.MAX_PLAINTEXT_BYTES,
    working_key: WorkingKey | None = None,
) -> dict[str, Any]:
    """Recover a file only after the entire container has authenticated.

    With a working key, the result is a temporary copy sealed with it.
    """
    started = time.monotonic()
    check = _cancel_check(cancel)
    check()
    destination, overwrite, warnings = select_output(source, destination, encrypting=False,
                                                     overwrite=overwrite, safe_location=safe_location)
    with open_source(source, max_bytes=format6.MAX_CONTAINER_BYTES) as (opened, before):
        with AtomicOutput(
            destination, source=source, source_identity=(before.st_dev, before.st_ino), overwrite=overwrite
        ) as output:
            check_free_space(output.path.parent, min(before.st_size, max_plaintext_bytes))
            metadata = format6.decrypt_stream(
                opened,
                SealedWriter(output.file, working_key) if working_key else output.file,
                password,
                total_bytes=before.st_size,
                progress=progress,
                stage=stage,
                trace=trace,
                cancel_check=check,
                max_plaintext_bytes=max_plaintext_bytes,
            )
            ensure_source_unchanged(opened, before)
            check()
            if stage:
                stage("publish", None)
            output.commit()
            metadata["destination"] = str(output.path)
            return _result(metadata, "decrypt", started, warnings + output.warnings)


def verify_file(
    source: PathLike, password: str | bytes, *, progress: Progress = None, cancel: Cancellation | None = None,
    max_plaintext_bytes: int = format6.MAX_PLAINTEXT_BYTES
) -> dict[str, Any]:
    """Authenticate and decode every record while discarding recovered bytes."""
    started = time.monotonic()
    check = _cancel_check(cancel)
    check()
    with open_source(source, max_bytes=format6.MAX_CONTAINER_BYTES) as (opened, before):
        metadata = format6.decrypt_stream(
            opened,
            _DiscardSink(),
            password,
            total_bytes=before.st_size,
            progress=progress,
            cancel_check=check,
            max_plaintext_bytes=max_plaintext_bytes,
        )
        ensure_source_unchanged(opened, before)
        check()
    result = _result(metadata, "verify", started)
    result["verified"] = True
    return result


def inspect_file(source: PathLike) -> dict[str, Any]:
    """Read bounded public metadata. This operation cannot authenticate it."""
    started = time.monotonic()
    with open_source(source, max_bytes=format6.MAX_CONTAINER_BYTES) as (opened, before):
        metadata = format6.inspect_header(opened.read(format6.HEADER.size))
        ensure_source_unchanged(opened, before)
    metadata.update(input_bytes=before.st_size, output_bytes=0, authenticated=False)
    return _result(metadata, "inspect", started)
