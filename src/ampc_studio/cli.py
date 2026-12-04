"""Command-line interface with private secret input and stable error codes."""

from __future__ import annotations

import argparse
import errno
import getpass
import json
import os
import platform
import stat
import sys
import time
import warnings
from pathlib import Path

from . import __version__
from .errors import (
    AMPCError,
    AuthenticationError,
    CancelledError,
    FormatError,
    OutputExistsError,
    ResourceLimitError,
    ValidationError,
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ampc-studio",
        allow_abbrev=False,
        description="AMPC Studio: cifrado matricial y protección autenticada de archivos.",
    )
    parser.add_argument("--version", action="version", version=f"AMPC Studio {__version__}")
    sub = parser.add_subparsers(dest="command")
    for name, description in (
        ("encrypt", "Cifrar un archivo"),
        ("decrypt", "Descifrar un archivo"),
        ("verify", "Verificar el contenido completo sin guardar texto claro"),
        ("inspect", "Consultar la cabecera pública sin autenticarla"),
    ):
        cmd = sub.add_parser(name, help=description, description=description, allow_abbrev=False)
        cmd.add_argument("source", help="Archivo de entrada")
        if name in ("encrypt", "decrypt"):
            cmd.add_argument("destination", nargs="?", help="Archivo de salida (si se omite, elige un nombre y una ubicación seguros)")
            cmd.add_argument("--safe-location", action="store_true", help="Permitir una ubicación privada alternativa si la solicitada no es segura")
            cmd.add_argument(
                "--overwrite",
                action="store_true",
                help="Reemplazar un destino existente al completar la operación",
            )
        if name == "encrypt":
            cmd.add_argument(
                "--recovery-key-file", metavar="ARCHIVO", help="Guardar la clave generada en un archivo privado nuevo"
            )
        if name in ("decrypt", "verify"):
            secret = cmd.add_mutually_exclusive_group()
            secret.add_argument(
                "--password-file", metavar="ARCHIVO", help="Leer una contraseña UTF-8 de un archivo privado"
            )
            secret.add_argument(
                "--password-stdin", action="store_true", help="Leer una línea UTF-8 desde la entrada estándar"
            )
        cmd.add_argument("--json", action="store_true", help="Resultado JSON para automatización")
    gui = sub.add_parser("gui", help="Abrir la interfaz local en el navegador", allow_abbrev=False)
    gui.add_argument("--port", type=int, default=0, help="Puerto local; 0 elige uno libre")
    gui.add_argument("--no-browser", action="store_true", help="Mostrar la dirección sin abrir el navegador")
    doctor = sub.add_parser("doctor", help="Comprobar el entorno y las primitivas", allow_abbrev=False)
    doctor.add_argument("--json", action="store_true")
    return parser


def _decode_secret(raw: bytes) -> str:
    if raw.endswith(b"\r\n"):
        raw = raw[:-2]
    elif raw.endswith(b"\n"):
        raw = raw[:-1]
    if not raw or len(raw) > 1024:
        raise ValidationError("La contraseña debe contener entre 1 y 1024 bytes UTF-8.")
    try:
        return raw.decode("utf-8")
    except UnicodeError as exc:
        raise ValidationError("La contraseña debe usar UTF-8 válido.") from exc


def _read_password_file(value: str) -> bytes:
    path = Path(value).expanduser()
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValidationError("El archivo de contraseña debe ser regular y no puede ser un enlace.")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValidationError("El archivo de contraseña debe ser regular.")
        if os.name == "posix" and info.st_mode & 0o077:
            raise ValidationError("El archivo de contraseña debe ser privado: utiliza chmod 600.")
        if sys.platform == "win32":
            from ._winio import require_private_password_file

            require_private_password_file(fd)
        if info.st_size > 1026:
            raise ValidationError("El archivo de contraseña supera el tamaño admitido.")
        # Read directly from the descriptor: no buffered wrapper can leak its
        # ownership if allocation fails. The bounded extra byte detects growth.
        raw = bytearray()
        while len(raw) < 1027:
            chunk = os.read(fd, 1027 - len(raw))
            if not chunk:
                break
            raw.extend(chunk)
        return bytes(raw)
    finally:
        os.close(fd)


def _password(args) -> str:
    if args.password_file:
        return _decode_secret(_read_password_file(args.password_file))
    if args.password_stdin:
        return _decode_secret(sys.stdin.buffer.readline(1027))
    return _prompt_secret("Clave de recuperación: ")


def _prompt_secret(prompt: str) -> str:
    # getpass otherwise falls back to an echoing stream when no private TTY is
    # available. Treat that warning as an error before a secret can be echoed.
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            return getpass.getpass(prompt)
    except getpass.GetPassWarning as exc:
        raise ValidationError(
            "No hay una terminal privada; utiliza --password-file o --password-stdin."
        ) from exc


def _doctor() -> dict:
    from io import BytesIO

    from . import format6
    from .algorithm import backend_info, decrypt_inner, encrypt_inner

    key, nonce, diversifier = bytes(range(32)), bytes(range(16)), bytes(range(32, 64))
    for mode, count in ((1, 28), (2, 32)):
        data = bytes(range(count))
        cipher = encrypt_inner(data, key, nonce, diversifier, mode)
        if decrypt_inner(cipher, key, nonce, diversifier, mode) != data:
            raise AMPCError("La autocomprobación AMPC ha fallado.")
    plain = b"AMPC Studio self-test"
    recovery = format6.RecoveryKey()
    sealed, restored = BytesIO(), BytesIO()
    format6.encrypt_stream(BytesIO(plain), sealed, recovery)
    encoded = sealed.getvalue()
    format6.decrypt_stream(BytesIO(encoded), restored, recovery.text)
    if restored.getvalue() != plain:
        raise AMPCError("La autocomprobación del contenedor Feistel y HMAC ha fallado.")
    try:
        format6.decrypt_stream(BytesIO(encoded[:-1] + bytes([encoded[-1] ^ 1])), BytesIO(), recovery.text)
    except AuthenticationError:
        pass
    else:
        raise AMPCError("La comprobación de integridad HMAC ha fallado.")
    return {
        "ok": True,
        "application": "AMPC Studio",
        "version": __version__,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "self_test_passed": True,
        **backend_info(),
    }


def _serve(*, port: int, open_browser: bool) -> None:
    from .web import serve

    serve(port=port, open_browser=open_browser)


def _progress(enabled: bool):
    last = 0.0

    def update(done: int, total: int) -> None:
        nonlocal last
        now = time.monotonic()
        if enabled and (now - last > 0.3 or done == total):
            percent = min(100.0, done * 100 / total) if total else 0.0
            print(
                f"\rProcesando: {percent:5.1f}% · {done:,}/{total:,} bytes",
                file=sys.stderr,
                end="",
                flush=True,
            )
            last = now

    return update


def _run_file_command(args, show_progress: bool) -> dict:
    from . import service

    if args.command == "inspect":
        return service.inspect_file(args.source)
    progress = _progress(show_progress)
    if args.command == "encrypt":
        from .format6 import RecoveryKey
        from .safeio import AtomicOutput

        key = RecoveryKey()
        key_file = None
        if args.recovery_key_file:
            writer = AtomicOutput(args.recovery_key_file)
            destination = Path(args.destination).expanduser() if args.destination else None
            if destination is not None and writer.path == destination.resolve():
                raise ValidationError("El contenedor y la clave deben guardarse en archivos distintos.")
            with writer:
                writer.file.write(key.text.encode("ascii") + b"\n")
                writer.commit()
            key_file = writer.path
            if destination is not None and destination.exists() and destination.samefile(key_file):
                raise ValidationError("El contenedor y la clave deben guardarse en archivos distintos.")
        else:
            if args.json or not (sys.stdin.isatty() and sys.stderr.isatty()):
                raise ValidationError("Usa --recovery-key-file para guardar la clave fuera de una sesión interactiva.")
            print(f"Guarda esta clave de recuperación\n{key.text}", file=sys.stderr, flush=True)
            if _prompt_secret("Pega la clave guardada para iniciar el cifrado: ") != key.text:
                raise ValidationError("La clave de recuperación no coincide.")
        result = service.encrypt_file(
            args.source, args.destination, key, overwrite=args.overwrite,
            safe_location=args.safe_location, progress=progress,
        )
        if key_file is not None:
            result["recovery_key_file"] = str(key_file)
        return result
    password = _password(args)
    try:
        if args.command == "decrypt":
            return service.decrypt_file(
                args.source, args.destination, password, overwrite=args.overwrite,
                safe_location=args.safe_location, progress=progress
            )
        return service.verify_file(args.source, password, progress=progress)
    finally:
        del password


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    structured = getattr(args, "json", False)
    show_progress = not structured and sys.stderr.isatty()
    try:
        if args.command in (None, "gui"):
            port = getattr(args, "port", 0)
            if not 0 <= port <= 65535:
                raise ValidationError("El puerto debe estar entre 0 y 65535.")
            _serve(port=port, open_browser=not getattr(args, "no_browser", False))
            return 0
        result = _doctor() if args.command == "doctor" else _run_file_command(args, show_progress)
        if show_progress and args.command not in ("doctor", "inspect"):
            print(file=sys.stderr)
        result["ok"] = True
        if structured:
            print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        elif args.command == "doctor":
            print(f"AMPC Studio {__version__}: autocomprobaciones correctas.")
            print(f"Motor: {result['backend']} · Python {result['python']}")
        elif args.command == "inspect":
            print("Cabecera pública consultada; la autenticidad requiere la contraseña.")
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            action = {
                "encrypt": "Cifrado completado",
                "decrypt": "Descifrado completado",
                "verify": "Verificación completa correcta",
            }[args.command]
            print(f"{action}. Formato: {result['format']}.")
            print(
                f"Entrada: {result['input_bytes']:,} bytes · Salida: {result['output_bytes']:,} bytes "
                f"· Tiempo: {result['elapsed_seconds']:.3f} s"
            )
            if result.get("destination"):
                print(f"Resultado guardado en: {result['destination']}")
            if result.get("recovery_key_file"):
                print(f"Clave de recuperación guardada en {result['recovery_key_file']}")
            for warning in result.get("warnings", []):
                print(f"Aviso: {warning}")
        return 0
    except (KeyboardInterrupt, CancelledError):
        error, code = "Operación cancelada.", 130
    except AuthenticationError as exc:
        error, code = str(exc), 3
    except ResourceLimitError as exc:
        error, code = str(exc), 4
    except OutputExistsError as exc:
        error, code = str(exc), 5
    except (ValidationError, FormatError) as exc:
        error, code = str(exc), 2
    except OSError as exc:
        messages: dict[int | None, str] = {errno.ENOSPC: "No hay espacio suficiente para guardar el resultado.",
                    errno.EACCES: "No tienes permiso para acceder a esta ubicación.",
                    errno.EPERM: "El sistema no permite acceder a esta ubicación.",
                    errno.ENOENT: "El archivo o la carpeta indicada no existe.",
                    errno.EROFS: "La ubicación es de solo lectura.",
                    errno.ENAMETOOLONG: "El nombre del archivo o su ruta es demasiado largo."}
        error, code = messages.get(exc.errno, "No se pudo acceder al archivo o al dispositivo."), 6
        if exc.filename is not None:
            error += f" Ubicación: {exc.filename}"
    except EOFError:
        error, code = "No se ha podido leer la contraseña completa.", 6
    except AMPCError as exc:
        error, code = str(exc), 1
    except MemoryError:
        error, code = "No hay memoria suficiente para completar la operación.", 4
    except Exception:  # noqa: BLE001 -- Public boundary must not expose internal exception data or secrets.
        error, code = "Se produjo un error interno. Ejecuta «doctor» y conserva el archivo original.", 70
    if structured:
        print(
            json.dumps({"ok": False, "error": error, "exit_code": code}, ensure_ascii=False), file=sys.stderr
        )
    else:
        print(f"Error: {error}", file=sys.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
