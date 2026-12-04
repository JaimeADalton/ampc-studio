"""Single-user loopback application with private staging and bounded jobs.

This server is intentionally local. It is not designed to be published through
a reverse proxy or shared across users. Recovery keys are shown by the
authenticated issuance endpoint and kept in memory until use or expiration.
"""
from __future__ import annotations

import base64
import binascii
import errno
import hmac
import importlib
import json
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from contextlib import suppress
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from . import __version__
from .algorithm import backend_info
from .errors import AMPCError, CancelledError, ResourceLimitError
from .format6 import RecoveryKey, container_size_for
from .safeio import check_free_space, private_workspace, remove_workspace
from .sealed import SealedReader, SealedWriter, WorkingKey
from .trace import JobTrace

MIB = 1024 * 1024
MAX_UPLOAD_BYTES = 128 * MIB
MAX_WORKSPACE_BYTES = 256 * MIB
RESULT_TTL_SECONDS = 30 * 60
CHUNK_BYTES = 65536

ASSET_ROOT = Path(__file__).with_name("assets")
ASSETS = {"/": ("index.html", "text/html; charset=utf-8"),
          "/assets/app.css": ("app.css", "text/css; charset=utf-8"),
          "/assets/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/assets/flow.js": ("flow.js", "text/javascript; charset=utf-8"),
          "/assets/favicon.svg": ("favicon.svg", "image/svg+xml")}
BUSY = frozenset(("receiving", "queued", "running", "cancelling"))
RESULT_FIELDS = frozenset(("operation", "format", "input_bytes", "output_bytes",
                           "elapsed_seconds", "warnings", "verified", "authenticated", "protection",
                           "version", "rounds", "data_records", "chunk_size"))


class RequestError(Exception):
    def __init__(self, status: int, message: str):
        self.status, self.message = status, message
        super().__init__(message)


def encryption_limit() -> int:
    low, high = 0, MAX_UPLOAD_BYTES
    while low < high:
        middle = (low + high + 1) // 2
        if middle + 2 * container_size_for(middle) <= MAX_WORKSPACE_BYTES:
            low = middle
        else:
            high = middle - 1
    return low


def _same_account(client: tuple[str, int], port: int) -> bool:
    """Linux shows the browser's arguments, token included, to every account on the computer.

    Only this account, or root, may use the session. WSL forwards Windows browsers as root.
    """
    if not sys.platform.startswith("linux"):
        return True

    def entry(host: str, number: int) -> str:
        return f"{int.from_bytes(socket.inet_aton(host), sys.byteorder):08X}:{number:04X}"

    local, remote = entry(*client), entry("127.0.0.1", port)
    # The table can skip a row when other connections close while it is being read.
    for table in ("tcp", "tcp6") * 2:
        with suppress(OSError):
            rows = Path("/proc/net", table).read_text().splitlines()
            if not rows:
                return True  # WSL 1 does not list connections, not even the column names.
            for line in rows[1:]:
                fields = line.split()
                if fields[1].endswith(local) and fields[2].endswith(remote):
                    # A socket its owner has closed is listed as root, so it must still be open.
                    return fields[3] == "01" and int(fields[7]) in (0, os.geteuid())
    return False


def _safe_name(name: str) -> str:
    value = name.replace("\\", "/").rsplit("/", 1)[-1]
    value = "".join(character for character in value if ord(character) >= 32 and ord(character) != 127)
    value = value.strip(" .")[:180]
    return value if value else "archivo"


def _text(value: Any, label: str, maximum: int = 1024) -> str:
    if not isinstance(value, str):
        raise RequestError(400, f"El campo {label} debe ser texto.")
    try:
        encoded = value.encode("utf-8")
    except UnicodeError as exc:
        raise RequestError(400, f"El campo {label} contiene Unicode no válido.") from exc
    if len(encoded) > maximum:
        raise RequestError(400, f"El campo {label} supera el límite permitido.")
    return value


def _bad_constant(value):
    raise ValueError("JSON non-finite value")


def _options(encoded: str | None) -> dict:
    if not encoded or len(encoded) > 16384:
        raise RequestError(400, "Faltan las opciones de la operación o son demasiado largas.")
    try:
        data = json.loads(base64.b64decode(encoded, validate=True).decode("utf-8"), parse_constant=_bad_constant)
    except (ValueError, UnicodeError, binascii.Error, RecursionError) as exc:
        raise RequestError(400, "Las opciones de la operación no son válidas.") from exc
    if not isinstance(data, dict):
        raise RequestError(400, "Las opciones deben ser un objeto JSON.")
    operation = _text(data.get("operation"), "operación", 20)
    if operation not in ("encrypt", "decrypt", "verify"):
        raise RequestError(400, "Operación no admitida.")
    filename = _text(data.get("filename"), "nombre de archivo", 1024)
    credential = "key_id" if operation == "encrypt" else "password"
    if data.keys() - {"operation", "filename", credential, "academic_trace"}:
        raise RequestError(400, "La operación contiene campos no admitidos.")
    academic_trace = data.get("academic_trace", False)
    if type(academic_trace) is not bool or (academic_trace and operation == "verify"):
        raise RequestError(400, "La traza académica solo está disponible al cifrar o descifrar.")
    if not filename:
        raise RequestError(400, "Selecciona un archivo.")
    secret = _text(data.get(credential, ""), "clave de recuperación" if operation == "encrypt" else "contraseña")
    if operation == "encrypt":
        if not re.fullmatch(r"[0-9a-f]{32}", secret):
            raise RequestError(400, "Genera y guarda la clave de recuperación antes de cifrar.")
    elif not secret:
        raise RequestError(400, "Introduce la contraseña o la clave de recuperación.")
    return {"operation": operation, "filename": _safe_name(filename), credential: secret,
            "academic_trace": academic_trace}


@dataclass
class Job:
    id: str
    operation: str
    filename: str
    directory: Path
    source: Path
    output: Path
    input_bytes: int
    download_name: str
    status: str = "receiving"
    processed_bytes: int = 0
    total_bytes: int = 0
    error: str | None = None
    result: dict | None = None
    cancel: threading.Event = field(default_factory=threading.Event)
    thread: threading.Thread | None = None
    last_access: float = field(default_factory=time.monotonic)
    downloads: int = 0
    saved: bool = False
    started_at: float | None = None
    phase: str = "upload"
    phase_record: int | None = None
    trace: JobTrace | None = None
    # Seals the readable copy: the upload when encrypting and the result when decrypting.
    working_key: WorkingKey = field(default_factory=WorkingKey, repr=False)

    def trace_available(self) -> bool:
        if self.trace is None:
            return False
        if self.operation == "decrypt":
            return self.status == "completed" and self.result is not None and self.result.get("authenticated") is True
        return True

    def public(self) -> dict:
        elapsed = (time.monotonic() - self.started_at) if self.started_at is not None else 0.0
        trace_available = self.trace_available()
        if self.result is not None:
            elapsed = self.result.get("elapsed_seconds", elapsed)
        return {"id": self.id, "operation": self.operation, "filename": self.filename,
                "elapsed_seconds": elapsed,
                "status": self.status, "processed_bytes": self.processed_bytes,
                "phase": self.phase, "phase_record": self.phase_record,
                "trace": self.trace.summary(reveal=trace_available) if self.trace else None,
                "trace_available": trace_available,
                "total_bytes": self.total_bytes, "input_bytes": self.input_bytes,
                "error": self.error, "result": self.result, "saved": self.saved,
                "download_name": self.download_name if self.status == "completed" and self.operation != "verify" else None}


class ApplicationState:
    def __init__(self, service_module):
        self.token = secrets.token_hex(32)
        self.workspace = private_workspace()
        self.service = service_module
        self.lock = threading.RLock()
        self.job: Job | None = None
        self.pending_key: tuple[str, RecoveryKey, float] | None = None
        self.closing = False

    def config(self) -> dict:
        with self.lock:
            self.expire()
            return {"version": __version__, "max_upload_bytes": MAX_UPLOAD_BYTES,
                    "max_workspace_bytes": MAX_WORKSPACE_BYTES,
                    "max_encrypt_bytes": encryption_limit(),
                    "native_engine": backend_info()["native_available"],
                    "result_ttl_seconds": RESULT_TTL_SECONDS,
                    "job": self.job.public() if self.job else None}

    def issue_recovery_key(self) -> dict:
        with self.lock:
            if self.closing:
                raise RequestError(503, "La aplicación se está cerrando.")
            key_id = secrets.token_hex(16)
            key = RecoveryKey()
            self.pending_key = key_id, key, time.monotonic()
            return {"key_id": key_id, "recovery_key": key.text}

    def reserve(self, options: dict, size: int) -> Job:
        with self.lock:
            self.expire()
            if self.closing:
                raise RequestError(503, "La aplicación se está cerrando.")
            if self.job is not None:
                raise RequestError(409, "Finaliza o limpia el trabajo anterior antes de iniciar otro.")
            pending = self.pending_key
            if options["operation"] == "encrypt" and (pending is None or options.get("key_id") != pending[0]):
                raise RequestError(409, "La clave ya no está disponible. Genera y guarda una nueva antes de cifrar.")
            directory = Path(tempfile.mkdtemp(prefix="job-", dir=self.workspace))
            directory.chmod(0o700)  # Newly created inside the owned private workspace.
            filename = options["filename"]
            download = filename + ".ampc" if options["operation"] == "encrypt" else (
                filename[:-5] if filename.lower().endswith(".ampc") and len(filename) > 5 else filename + ".recuperado"
            )
            job = Job(secrets.token_hex(12), options["operation"], filename, directory,
                      directory / "input.bin", directory / "output.bin", size, download, total_bytes=size,
                      trace=JobTrace() if options.get("academic_trace") and options["operation"] != "verify" else None)
            if job.operation == "encrypt" and pending is not None:
                options["recovery_key"] = pending[1]
                self.pending_key = None
            self.job = job
            return job

    def lookup(self, job_id: str, *, touch=True) -> Job:
        with self.lock:
            job = self.job
            if job is None or job.id != job_id:
                raise RequestError(404, "El trabajo no existe o ha caducado.")
            if touch:
                job.last_access = time.monotonic()
            return job

    def clear(self, expected_job_id: str | None = None) -> None:
        with self.lock:
            job = self.job
            if expected_job_id is not None and (job is None or job.id != expected_job_id):
                raise RequestError(404, "El trabajo no existe o ha caducado.")
            if job is None:
                return
            if job.status in BUSY or job.downloads:
                raise RequestError(409, "Espera a que termine la operación o la descarga antes de limpiar.")
            shutil.rmtree(job.directory, ignore_errors=False) if job.directory.exists() else None
            job.trace = None
            self.job = None

    def expire(self) -> None:
        with self.lock:
            now = time.monotonic()
            if self.pending_key and now - self.pending_key[2] > RESULT_TTL_SECONDS:
                self.pending_key = None
            job = self.job
            if job and job.status not in BUSY and not job.downloads and now - job.last_access > RESULT_TTL_SECONDS:
                self.clear()

    def abandon(self, job: Job, error: str) -> None:
        # Publish a terminal status only after the cleanup attempt has finished.
        # While the job is busy, clear/expiry cannot race with its removal.
        try:
            shutil.rmtree(job.directory)
        except FileNotFoundError:
            pass
        except OSError:
            error += " No se pudieron retirar todos los temporales; vuelve a intentar limpiar el trabajo."
        with self.lock:
            job.status = "cancelled" if job.cancel.is_set() else "failed"
            job.error = error
            job.result = None
            job.trace = None  # Drops the captured contents and their record keys.
            job.last_access = time.monotonic()

    def run(self, job: Job, options: dict) -> None:
        secret = options.pop("recovery_key" if job.operation == "encrypt" else "password")
        try:
            with self.lock:
                if job.cancel.is_set() or self.closing:
                    raise CancelledError("Operación cancelada.")
                job.status = "running"
                job.started_at = time.monotonic()
            def progress(done: int, total: int) -> None:
                with self.lock:
                    job.processed_bytes = max(0, int(done))
                    job.total_bytes = max(0, int(total))
            def stage(phase: str, record: int | None) -> None:
                with self.lock:
                    job.phase = phase
                    job.phase_record = record
            common = {"progress": progress, "cancel": job.cancel}
            if job.operation == "encrypt":
                result = self.service.encrypt_file(job.source, job.output, secret, stage=stage, trace=job.trace,
                                                   working_key=job.working_key, **common)
            elif job.operation == "decrypt":
                result = self.service.decrypt_file(job.source, job.output, secret,
                    max_plaintext_bytes=min(MAX_WORKSPACE_BYTES - 2 * job.input_bytes, 1 << 30), stage=stage,
                    trace=job.trace, working_key=job.working_key, **common)
            else:
                result = self.service.verify_file(job.source, secret, **common)
            if job.operation != "verify" and job.input_bytes + job.output.stat().st_size > MAX_WORKSPACE_BYTES:
                raise RequestError(413, "El resultado supera el espacio temporal permitido.")
            public_result = {key: value for key, value in result.items() if key in RESULT_FIELDS}
            json.dumps(public_result, ensure_ascii=False, allow_nan=False)
            with self.lock:
                job.result = public_result
                job.status = "completed"
                job.last_access = time.monotonic()
        except CancelledError:
            self.abandon(job, "Operación cancelada. Puedes seleccionar otro archivo.")
        except (AMPCError, RequestError) as exc:
            self.abandon(job, str(exc))
        except OSError as exc:
            message = "No hay espacio suficiente para guardar el resultado." if exc.errno == errno.ENOSPC else "No se pudo acceder al archivo temporal o completar su escritura."
            self.abandon(job, message)
        except MemoryError:
            self.abandon(job, "No hay memoria suficiente para completar la operación.")
        except Exception:  # noqa: BLE001 - job boundary must clean up without exposing secrets.
            self.abandon(job, "Se produjo un error interno. Conserva el archivo original y vuelve a iniciar la aplicación.")
        finally:
            del secret
            options.clear()

    def start(self, job: Job, options: dict) -> None:
        with self.lock:
            if self.closing or job.cancel.is_set():
                raise CancelledError("La sesión se está cerrando o la carga fue cancelada.")
            job.status = "queued"
            job.thread = threading.Thread(target=self.run, args=(job, options), name="ampc-job", daemon=False)
            job.thread.start()

    def cancel_for_close(self) -> None:
        with self.lock:
            self.closing = True
            self.pending_key = None
            if self.job:
                self.job.cancel.set()

    def close(self) -> None:
        self.cancel_for_close()
        with self.lock:
            thread = self.job.thread if self.job else None
        if thread is not None:
            thread.join()
        with self.lock:
            if self.job is not None:
                self.job.trace = None
                self.job = None
        remove_workspace(self.workspace)


class LocalServer(ThreadingHTTPServer):
    daemon_threads = False  # server_close joins handlers after interrupting their sockets.
    allow_reuse_address = False

    def __init__(self, port: int, service_module):
        self._slots = threading.BoundedSemaphore(8)
        self._serving = threading.Event()
        self._closed = threading.Event()
        self._close_complete = threading.Event()
        self._close_lock = threading.Lock()
        self._active_requests: set[socket.socket] = set()
        self.state = ApplicationState(service_module)
        try:
            super().__init__(("127.0.0.1", port), Handler)
        except BaseException:
            self.state.close()
            raise
        self.origin = f"http://127.0.0.1:{self.server_port}"
        self.url = self.origin + "/#token=" + self.state.token

    def serve_forever(self, poll_interval=0.2):
        with self._close_lock:
            if self._closed.is_set():
                return
            self._serving.set()
        try:
            super().serve_forever(poll_interval=poll_interval)
        finally:
            self._serving.clear()

    def process_request(self, request, client_address):
        with self._close_lock:
            admitted = not self._closed.is_set() and self._slots.acquire(blocking=False)
            if admitted:
                self._active_requests.add(request)
        if not admitted:
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._release_request(request)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release_request(request)

    def _release_request(self, request: socket.socket) -> None:
        with self._close_lock:
            self._active_requests.remove(request)
            self._slots.release()

    def handle_error(self, request, client_address):
        # Never log request headers, bodies, passwords, token or private paths.
        pass

    def service_actions(self):
        # A later clear/close retries removal; files stay private.
        with suppress(OSError):
            self.state.expire()

    def close_application(self):
        with self._close_lock:
            already_closing = self._closed.is_set()
            self._closed.set()
            requests = tuple(self._active_requests)
        if already_closing:
            self._close_complete.wait()
            return
        try:
            self.state.cancel_for_close()
            try:
                if self._serving.is_set():
                    self.shutdown()
            finally:
                for request in requests:
                    with suppress(OSError):
                        request.shutdown(socket.SHUT_RDWR)
                try:
                    self.server_close()
                finally:
                    self.state.close()
        finally:
            self._close_complete.set()


class Handler(BaseHTTPRequestHandler):
    server: LocalServer
    protocol_version = "HTTP/1.0"
    server_version = "AMPC"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def log_message(self, format, *args):
        pass

    def _headers(self, status: int, content_type: str, length: int, extra: dict | None = None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()

    def _json(self, status: int, data: dict):
        payload = json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8")
        self._headers(status, "application/json; charset=utf-8", len(payload))
        self.wfile.write(payload)

    def _check(self, *, api=False, mutating=False):
        if not _same_account(self.client_address, self.server.server_port):
            raise RequestError(403, "Solo la cuenta que abrió AMPC puede usar esta sesión.")
        expected = f"127.0.0.1:{self.server.server_port}"
        if self.headers.get_all("Host") != [expected]:
            raise RequestError(403, "Host no autorizado.")
        origins = self.headers.get_all("Origin") or []
        if len(origins) > 1:
            raise RequestError(403, "Origen no autorizado.")
        origin = origins[0] if origins else None
        if origin is not None and origin != self.server.origin:
            raise RequestError(403, "Origen no autorizado.")
        if mutating and origin != self.server.origin:
            raise RequestError(403, "La operación requiere el origen local de la aplicación.")
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            raise RequestError(403, "Solicitud de otro sitio no autorizada.")
        if api:
            tokens = self.headers.get_all("X-AMPC-Token") or []
            if len(tokens) != 1:
                raise RequestError(403, "La sesión no está autorizada.")
            try:
                valid = hmac.compare_digest(tokens[0].encode("ascii"), self.server.state.token.encode("ascii"))
            except UnicodeError:
                valid = False
            if not valid:
                raise RequestError(403, "La sesión no está autorizada.")

    def _length(self, maximum=MAX_UPLOAD_BYTES) -> int:
        values = self.headers.get_all("Content-Length") or []
        if self.headers.get("Transfer-Encoding") is not None or len(values) != 1 or re.fullmatch(r"[0-9]{1,12}", values[0]) is None:
            raise RequestError(400, "La longitud de la solicitud no es válida.")
        size = int(values[0])
        if size > maximum:
            raise RequestError(413, "El archivo supera el límite de esta interfaz.")
        return size

    def _path(self) -> str:
        try:
            parsed = urlsplit(self.path)
        except ValueError as exc:
            raise RequestError(400, "Ruta no válida.") from exc
        if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment or "%" in parsed.path or ".." in parsed.path:
            raise RequestError(400, "Ruta no válida.")
        return parsed.path

    def _handle(self, method: str):
        try:
            path = self._path()
            self._check(api=path.startswith("/api/"), mutating=method == "POST")
            if method == "GET":
                self._get(path)
            else:
                self._post(path)
        except RequestError as exc:
            self._json(exc.status, {"error": exc.message})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass
        except Exception:  # noqa: BLE001 - HTTP boundary returns a sanitized failure.
            with suppress(OSError):
                self._json(500, {"error": "No se pudo completar la solicitud."})

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def _get(self, path: str):
        if path in ASSETS:
            name, mime = ASSETS[path]
            payload = (ASSET_ROOT / name).read_bytes()
            self._headers(200, mime, len(payload))
            self.wfile.write(payload)
            return
        if path == "/api/config":
            self._json(200, self.server.state.config())
            return
        match = re.fullmatch(r"/api/jobs/([0-9a-f]{24})/blocks/([0-9]{1,6})/([0-9]{1,6})", path)
        if match:
            with self.server.state.lock:
                # The animation asks for blocks on its own, so they must not keep the result alive.
                job = self.server.state.lookup(match[1], touch=False)
                if job.trace and not job.trace_available():
                    raise RequestError(409, "Los bloques requieren verificar el archivo completo.")
                trace = job.trace
            block = trace.block(int(match[2]), int(match[3])) if trace else None
            if block is None:
                raise RequestError(404, "Ese bloque todavía no se ha procesado.")
            self._json(200, block)
            return
        match = re.fullmatch(r"/api/jobs/([0-9a-f]{24})(/download)?", path)
        if not match:
            raise RequestError(404, "Recurso no encontrado.")
        job = self.server.state.lookup(match[1])
        if match[2]:
            self._download(job)
        else:
            with self.server.state.lock:
                snapshot = job.public()
            self._json(200, snapshot)

    def _post(self, path: str):
        if path == "/api/jobs":
            self._upload()
            return
        if self._length(0) != 0:
            raise RequestError(400, "Esta operación no admite cuerpo.")
        if path == "/api/recovery-key":
            self._json(200, self.server.state.issue_recovery_key())
            return
        if path == "/api/clear":
            self.server.state.clear()
            self._json(200, {"cleared": True})
            return
        if path == "/api/shutdown":
            self._json(200, {"closing": True})
            threading.Thread(target=self.server.close_application, name="ampc-close", daemon=False).start()
            return
        match = re.fullmatch(r"/api/jobs/([0-9a-f]{24})/(cancel|clear)", path)
        if not match:
            raise RequestError(404, "Operación no encontrada.")
        job = self.server.state.lookup(match[1])
        if match[2] == "clear":
            self.server.state.clear(expected_job_id=job.id)
            self._json(200, {"cleared": True})
            return
        with self.server.state.lock:
            if job.status in BUSY:
                job.cancel.set()
                job.status = "cancelling"
            snapshot = job.public()
        self._json(202, snapshot)

    def _upload(self):
        size = self._length()
        try:
            job, options = self._admit(size)
        except RequestError:
            # The browser shows the reason only if its whole upload has been read.
            while size and (part := self.rfile.read(min(size, CHUNK_BYTES))):
                size -= len(part)
            raise
        self._receive(job, options, size)

    def _admit(self, size: int) -> tuple[Job, dict]:
        options = _options(self.headers.get("X-AMPC-Options"))
        if options["operation"] == "encrypt":
            required = size + 2 * container_size_for(size)
        elif options["operation"] == "decrypt":
            required = 2 * size + min(size, MAX_WORKSPACE_BYTES - 2 * size)
        else:
            required = 2 * size
        if required > MAX_WORKSPACE_BYTES or 2 * size > MAX_WORKSPACE_BYTES:
            raise RequestError(413, "La operación superaría el espacio temporal permitido.")
        try:
            check_free_space(self.server.state.workspace, required)
        except ResourceLimitError as exc:
            raise RequestError(507, str(exc)) from exc
        return self.server.state.reserve(options, size), options

    def _receive(self, job: Job, options: dict, size: int):
        try:
            if sys.platform == "win32":
                from ._winio import open_private_output

                descriptor = open_private_output(job.source)
            else:
                descriptor = os.open(
                    job.source, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600,
                )
            try:
                if sys.platform == "win32":
                    from ._winio import require_persistent_acl

                    require_persistent_acl(descriptor)
                elif hasattr(os, "fchmod"):
                    os.fchmod(descriptor, 0o600)
                output = os.fdopen(descriptor, "wb")
            except BaseException:
                with suppress(OSError):
                    os.close(descriptor)
                raise
            with output:
                upload = SealedWriter(output, job.working_key) if job.operation == "encrypt" else output
                remaining = size
                while remaining:
                    if job.cancel.is_set() or self.server.state.closing:
                        raise CancelledError("Carga cancelada.")
                    part = self.rfile.read(min(remaining, CHUNK_BYTES))
                    if not part:
                        raise RequestError(400, "La carga del archivo quedó incompleta.")
                    upload.write(part)
                    remaining -= len(part)
            self.server.state.start(job, options)
        except BaseException:
            options.clear()
            self.server.state.abandon(job, "La carga se interrumpió. Vuelve a seleccionar el archivo.")
            raise
        # Once the worker owns the job, a disconnected browser must not remove
        # its input or clear its options. The session can recover it via config.
        with self.server.state.lock:
            snapshot = job.public()
        self._json(202, snapshot)

    def _download(self, job: Job):
        with self.server.state.lock:
            if job.status != "completed" or job.operation == "verify":
                raise RequestError(409, "No hay un archivo completo disponible para descargar.")
            descriptor = os.open(job.output, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                file_info = os.fstat(descriptor)
                if not stat.S_ISREG(file_info.st_mode):
                    raise RequestError(409, "El resultado no está disponible.")
                source = os.fdopen(descriptor, "rb")
            except BaseException:
                with suppress(OSError):
                    os.close(descriptor)
                raise
            job.downloads += 1
        try:
            with source:
                disposition = "attachment; filename=\"archivo-ampc.bin\"; filename*=UTF-8''" + quote(job.download_name, safe="")
                self._headers(200, "application/octet-stream", file_info.st_size, {"Content-Disposition": disposition})
                result = SealedReader(source, job.working_key) if job.operation == "decrypt" else source
                shutil.copyfileobj(result, self.wfile, length=CHUNK_BYTES)
                job.saved = True
        finally:
            with self.server.state.lock:
                job.downloads -= 1
                job.last_access = time.monotonic()


def create_server(port=0, service_module=None) -> LocalServer:
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError("El puerto debe estar entre 0 y 65535.")
    if service_module is None:
        service_module = importlib.import_module("ampc_studio.service")
    return LocalServer(port, service_module)


def launch_browser(url: str) -> bool:
    # PyInstaller modifies the shared-library search path. A system browser must
    # receive its own normal environment, not the application's bundled copies.
    if sys.platform.startswith("linux") and getattr(sys, "frozen", False):
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY") or os.environ.get("BROWSER")):
            return False
        executable = shutil.which("xdg-open")
        if executable:
            environment = os.environ.copy()
            original = environment.get("LD_LIBRARY_PATH_ORIG")
            if original is None:
                environment.pop("LD_LIBRARY_PATH", None)
            else:
                environment["LD_LIBRARY_PATH"] = original
            child = subprocess.Popen([executable, url], env=environment,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                return child.wait(timeout=0.2) == 0
            except subprocess.TimeoutExpired:
                return True
        return False
    return webbrowser.open(url)


def serve(port=0, open_browser=True):
    server = create_server(port)
    print("AMPC Studio · sesión local privada", flush=True)
    print(server.url, flush=True)
    print("Conserva privada esta dirección. Cierra la aplicación desde la interfaz o con Ctrl+C.", flush=True)
    if open_browser:
        try:
            launched = launch_browser(server.url)
        except OSError:
            launched = False
        if not launched:
            print("Abre manualmente la dirección anterior en tu navegador.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.close_application()
