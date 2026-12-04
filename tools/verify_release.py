#!/usr/bin/env python3
"""Validate a packaged executable from independent private working storage.

This harness deliberately imports no application modules. Each subprocess has
PYTHONPATH and PYTHONHOME removed. It saves an incremental, secret-free report
after each verification step. A development wrapper requires --provisional
and a report filename other than v3_release_validation.json.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import platform
import queue
import re
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
WRONG_PASSWORD = "0" * 64
AUTO = object()
WIRE_PREFIX = b"AMPCPRO6\x06\x03\x01\x04"


def timestamp() -> str:
    return datetime.now(UTC).isoformat()


def digest_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


class VerificationFailure(Exception):
    """Messages are fixed by the harness and never include subprocess output."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise VerificationFailure(message)


def bundle_inventory(directory: Path) -> dict[str, Any]:
    """Identify all onedir runtime bytes, including native libraries and assets."""
    files = []
    for path in sorted(directory.rglob("*")):
        if path.is_symlink():
            require(path.resolve().is_relative_to(directory), "Bundle contains a link outside its directory.")
        if path.is_file():
            files.append(
                {
                    "path": path.relative_to(directory).as_posix(),
                    "bytes": path.stat().st_size,
                    "sha256": digest_file(path),
                }
            )
    canonical = json.dumps(files, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "sha256": hashlib.sha256(canonical).hexdigest(),
        "files": files,
        "file_count": len(files),
        "total_bytes": sum(entry["bytes"] for entry in files),
    }


class ReleaseValidator:
    def __init__(self, executable: Path, output: Path, provisional: bool, timeout: float, chromium: Path | None):
        self.executable = executable.resolve(strict=True)
        self.output = output.resolve()
        self.timeout = timeout
        self.chromium = chromium.resolve(strict=True) if chromium else None
        self.environment = os.environ.copy()
        for name in ("PYTHONPATH", "PYTHONHOME", "LD_LIBRARY_PATH", "LD_LIBRARY_PATH_ORIG", "XDG_RUNTIME_DIR"):
            self.environment.pop(name, None)
        self.report: dict[str, Any] = {
            "schema_version": 1,
            "artifact_type": "source_wrapper" if provisional else "packaged_executable",
            "production_evidence": not provisional,
            "executable_name": executable.name,
            "executable_sha256": digest_file(self.executable),
            "started_utc": timestamp(),
            "status": "in_progress",
            "runner_python": platform.python_version(),
            "runner_platform": platform.platform(),
            "independent_working_directory": True,
            "pythonpath_removed": True,
            "pythonhome_removed": True,
            "expected_container_signature": WIRE_PREFIX.hex(),
            "counters": {"cli_processes": 0, "http_requests": 0, "server_processes": 0},
            "checks": [],
            "artifacts": [],
        }
        self.output.parent.mkdir(parents=True, exist_ok=True)
        with self.executable.open("rb") as binary:
            magic = binary.read(4)
        if not provisional:
            require(magic == b"\x7fELF" or magic[:2] == b"MZ", "A packaged ELF or PE executable is required.")
            self.report["runtime_bundle"] = bundle_inventory(self.executable.parent)
        self.save()

    def save(self) -> None:
        temporary = self.output.with_name(self.output.name + ".writing")
        with temporary.open("w", encoding="utf-8") as report_file:
            json.dump(self.report, report_file, ensure_ascii=False, sort_keys=True, indent=2)
            report_file.write("\n")
            report_file.flush()
            os.fsync(report_file.fileno())
        os.replace(temporary, self.output)

    def check(self, name: str, action: Callable[[], Any]) -> Any:
        started = time.monotonic()
        self.report["current_check"] = name
        self.save()
        try:
            result = action()
        except BaseException as exc:
            entry = {
                "name": name,
                "passed": False,
                "elapsed_seconds": round(time.monotonic() - started, 6),
                "error_type": type(exc).__name__,
            }
            if isinstance(exc, VerificationFailure):
                entry["reason"] = str(exc)
            self.report["checks"].append(entry)
            self.report["status"] = "failed"
            self.save()
            print(f"FAIL {name}", flush=True)
            raise
        self.report["checks"].append(
            {"name": name, "passed": True, "elapsed_seconds": round(time.monotonic() - started, 6)}
        )
        self.save()
        print(f"PASS {name}", flush=True)
        return result

    def cli(self, arguments: list[str], *, expected: int = 0) -> dict[str, Any]:
        self.report["counters"]["cli_processes"] += 1
        self.save()
        completed = subprocess.run(
            [str(self.executable), *arguments, "--json"],
            cwd=self.working,
            env=self.environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=self.timeout,
            check=False,
        )
        require(completed.returncode == expected, "Unexpected CLI exit code.")
        raw = completed.stdout if expected == 0 else completed.stderr
        require(len(raw) < 65536, "CLI response exceeded the expected bounded size.")
        response = json.loads(raw.decode("utf-8"))
        require(isinstance(response, dict), "CLI response is not a JSON object.")
        require(response.get("ok") is (expected == 0), "CLI success flag does not match its exit code.")
        other = completed.stderr if expected == 0 else completed.stdout
        require(other == b"", "CLI mixed its structured output channels.")
        secrets_used = [WRONG_PASSWORD.encode()]
        if self.secret.exists():
            secrets_used.append(self.secret.read_bytes().strip())
        require(all(secret not in raw for secret in secrets_used), "CLI disclosed a test secret.")
        return response

    def _cli_scenarios(self) -> None:
        doctor = self.check("cli.doctor", lambda: self.cli(["doctor"]))
        require(doctor.get("self_test_passed") is True, "The executable self-test did not succeed.")
        self.report["application"] = {
            key: doctor[key] for key in ("version", "backend", "python", "cryptography") if key in doctor
        }
        protected = self.working / "fixed.ampc"
        recovered = self.working / "recovered"
        encrypted = self.check("cli.encrypt", lambda: self.cli(
            ["encrypt", str(self.source), str(protected), "--recovery-key-file", str(self.secret)]
        ))
        require(re.fullmatch(r"[0-9a-f]{64}", self.secret.read_text().strip()) is not None, "Invalid recovery key.")
        require(encrypted.get("authenticated") is True, "Encryption did not authenticate.")
        require(protected.read_bytes()[:12] == WIRE_PREFIX, "Unexpected security parameters.")
        inspected = self.check("cli.inspect", lambda: self.cli(["inspect", str(protected)]))
        require(inspected.get("authenticated") is False, "Inspection claimed authentication.")
        verified = self.check("cli.verify", lambda: self.cli(["verify", str(protected), *self.secret_args]))
        require(verified.get("verified") is True, "Full verification did not succeed.")
        self.check("cli.decrypt", lambda: self.cli(
            ["decrypt", str(protected), str(recovered), *self.secret_args]
        ))
        require(digest_file(recovered) == self.source_digest, "Recovered bytes differ from the source.")
        require(digest_file(self.source) == self.source_digest, "Original source changed.")
        if os.name == "posix":
            require(recovered.stat().st_mode & 0o777 == 0o600, "Recovered output is not private.")
        self.encrypted_fixture = protected
        self.check(
            "cli.wrong_password.verify",
            lambda: self.cli(
                ["verify", str(protected), "--password-file", str(self.wrong_secret)], expected=3
            ),
        )

        target = self.working / "preserved-target"
        preserved = b"Existing output must survive every failed operation."
        target.write_bytes(preserved)

        def bad_password_output():
            self.cli(
                [
                    "decrypt",
                    str(protected),
                    str(target),
                    "--overwrite",
                    "--password-file",
                    str(self.wrong_secret),
                ],
                expected=3,
            )
            require(target.read_bytes() == preserved, "Wrong password replaced the destination.")

        self.check("cli.wrong_password.preserves_output", bad_password_output)
        altered = self.working / "fixed.altered"
        damaged = bytearray(protected.read_bytes())
        damaged[-1] ^= 1
        altered.write_bytes(damaged)
        truncated = self.working / "fixed.truncated"
        truncated.write_bytes(protected.read_bytes()[:-1])
        for category, bad_input, code in (
            ("changed_final_tag", altered, 3),
            ("truncation", truncated, 2),
        ):

            def reject_bad_file(bad_input=bad_input, code=code):
                self.cli(
                    ["decrypt", str(bad_input), str(target), "--overwrite", *self.secret_args],
                    expected=code,
                )
                require(target.read_bytes() == preserved, "Damaged ciphertext replaced the destination.")
                require(
                    not list(self.working.glob(".ampc-*.tmp")),
                    "Failed operation left a private temporary.",
                )

            self.check(f"cli.{category}", reject_bad_file)

        def reject_existing():
            self.cli(["decrypt", str(protected), str(target), *self.secret_args], expected=5)
            require(target.read_bytes() == preserved, "No-overwrite operation replaced the destination.")

        self.check("cli.existing_destination", reject_existing)

        def overwrite_existing():
            self.cli(["decrypt", str(protected), str(target), "--overwrite", *self.secret_args])
            require(
                digest_file(target) == self.source_digest, "Explicit replacement did not recover exact bytes."
            )

        self.check("cli.authorized_overwrite", overwrite_existing)

        def reject_same_file():
            self.cli(
                ["encrypt", str(self.source), str(self.source), "--overwrite",
                 "--recovery-key-file", str(self.working / "unused-recovery-key")], expected=2
            )
            require(digest_file(self.source) == self.source_digest, "Same-file rejection damaged the input.")

        self.check("cli.identical_input_output", reject_same_file)

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        authenticated: bool = True,
        origin: object = AUTO,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        headers = {"Host": self.netloc}
        if authenticated:
            headers["X-AMPC-Token"] = self.token
        if origin is AUTO and method == "POST":
            headers["Origin"] = self.origin
        elif isinstance(origin, str):
            headers["Origin"] = origin
        headers.update(extra_headers or {})
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=min(self.timeout, 20))
        self.report["counters"]["http_requests"] += 1
        self.save()
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            content = response.read(8 * 1024 * 1024 + 1)
            require(len(content) <= 8 * 1024 * 1024, "Unexpectedly large HTTP response.")
            return response.status, dict(response.getheaders()), content
        finally:
            connection.close()

    def _status(self, method: str, path: str, expected: int, **kwargs) -> bytes:
        status, _headers, content = self._request(method, path, **kwargs)
        require(status == expected, "Unexpected HTTP response status.")
        return content

    def _clear_http(self) -> None:
        self._status("POST", "/api/clear", 200, body=b"")

    @staticmethod
    def _encoded_options(operation: str, filename: str, **credentials) -> str:
        options = {"operation": operation, "filename": filename, **credentials}
        return base64.b64encode(json.dumps(options, ensure_ascii=False).encode()).decode("ascii")

    def _issue_http_key(self) -> dict:
        issued = json.loads(self._status("POST", "/api/recovery-key", 200, body=b""))
        require(re.fullmatch(r"[0-9a-f]{64}", issued["recovery_key"]) is not None, "Invalid HTTP recovery key.")
        return issued

    def _upload_http(self, operation: str, data: bytes, **credentials) -> dict:
        if operation == "encrypt" and "key_id" not in credentials:
            credentials["key_id"] = self._issue_http_key()["key_id"]
        content = self._status(
            "POST",
            "/api/jobs",
            202,
            body=data,
            extra_headers={
                "X-AMPC-Options": self._encoded_options(
                    operation, "public-test-fixture.bin", **credentials
                ),
                "Content-Type": "application/octet-stream",
            },
        )
        response = json.loads(content)
        require(re.fullmatch(r"[0-9a-f]{24}", response.get("id", "")) is not None, "Invalid job identifier.")
        return response

    def _wait_job(self, job: dict, expected: str = "completed") -> dict:
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            job = json.loads(self._status("GET", "/api/jobs/" + job["id"], 200))
            if job["status"] not in ("receiving", "queued", "running", "cancelling"):
                require(job["status"] == expected, "Job finished in an unexpected state.")
                return job
            time.sleep(0.05)
        raise VerificationFailure("Local job exceeded the validation timeout.")

    def _server_start(self) -> None:
        self.report["counters"]["server_processes"] += 1
        self.save()
        self.server_process = subprocess.Popen(
            [str(self.executable), "gui", "--no-browser"],
            cwd=self.working,
            env=self.environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
        )
        urls: queue.Queue[str] = queue.Queue()

        def capture_url():
            if self.server_process.stdout is not None:
                for line in self.server_process.stdout:
                    if line.startswith("http://127.0.0.1:"):
                        urls.put(line.strip())

        self.reader = threading.Thread(target=capture_url, name="release-url-reader", daemon=True)
        self.reader.start()
        url = urls.get(timeout=min(self.timeout, 20))
        parsed = urlsplit(url)
        require(parsed.hostname == "127.0.0.1" and parsed.port is not None, "Server did not bind loopback.")
        self.port = parsed.port
        self.netloc = parsed.netloc
        self.origin = "http://" + self.netloc
        self.token = parse_qs(parsed.fragment).get("token", [""])[0]
        require(re.fullmatch(r"[0-9a-f]{64}", self.token) is not None, "Invalid session token format.")
        deadline = time.monotonic() + min(self.timeout, 10)
        while True:
            try:
                config = json.loads(self._status("GET", "/api/config", 200))
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
        require("token" not in config, "Configuration exposed the session token.")

    def _browser_journey(self) -> None:
        from playwright.sync_api import expect, sync_playwright

        private_url = f"{self.origin}/#token={self.token}"
        errors: list[str] = []
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=self.chromium, headless=True)
            try:
                page = browser.new_page(accept_downloads=True)
                page.on("pageerror", lambda error: errors.append(type(error).__name__))
                page.goto(private_url)
                expect(page.locator("#engine-status")).to_contain_text("Motor C activo")
                page.locator("#file-input").set_input_files(self.source)
                page.locator("#generate-password").click()
                field = page.locator("#password")
                expect(field).to_have_value(re.compile(r"[0-9a-f]{64}"))
                key = field.input_value()
                page.locator("#confirm-password").fill(key)
                page.locator("#submit").click()
                expect(page.locator("#status-title")).to_have_text("Tu archivo está cifrado", timeout=45000)
                with page.expect_download() as downloaded:
                    page.locator("#download").click()
                ciphertext = self.working / "navegador.ampc"
                downloaded.value.save_as(ciphertext)
                require(ciphertext.read_bytes()[:12] == WIRE_PREFIX, "Browser used a different container.")
                page.locator("#clear").click()
                expect(page.locator("#job-panel")).to_be_hidden()

                page.locator("#tab-decrypt").click()
                page.locator("#file-input").set_input_files(ciphertext)
                field.fill(key)
                page.locator("#submit").click()
                expect(page.locator("#status-title")).to_have_text("Archivo recuperado correctamente", timeout=45000)
                with page.expect_download() as downloaded:
                    page.locator("#download").click()
                recovered = self.working / "navegador-recuperado.bin"
                downloaded.value.save_as(recovered)
                require(digest_file(recovered) == self.source_digest, "Browser did not recover exact input bytes.")
                require(not errors, "A browser script failed during the journey.")
                page.locator("#clear").click()
                expect(page.locator("#job-panel")).to_be_hidden()
                self.report["chromium_version"] = browser.version
            finally:
                browser.close()

    def _duplicate_header(
        self,
        name: str,
        values: list[str],
        *,
        method: str = "GET",
        path: str = "/api/config",
        expected: int = 403,
    ) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        self.report["counters"]["http_requests"] += 1
        self.save()
        try:
            connection.putrequest(method, path, skip_host=True)
            if name.lower() != "host":
                connection.putheader("Host", self.netloc)
            if name.lower() != "x-ampc-token":
                connection.putheader("X-AMPC-Token", self.token)
            if method == "POST":
                connection.putheader("Origin", self.origin)
            for value in values:
                connection.putheader(name, value)
            connection.endheaders()
            response = connection.getresponse()
            require(response.status == expected, "Duplicate header was not rejected.")
            response.read()
        finally:
            connection.close()

    def _http_scenarios(self) -> None:
        try:
            self.check("http.server_start", self._server_start)

            def static_headers():
                status, headers, _body = self._request("GET", "/", authenticated=False)
                require(status == 200, "Application page is unavailable.")
                require(headers.get("Cache-Control") == "no-store", "Application page is cacheable.")
                require(headers.get("X-Frame-Options") == "DENY", "Frame protection is absent.")
                require("default-src 'self'" in headers.get("Content-Security-Policy", ""), "CSP is absent.")

            self.check("http.static_security_headers", static_headers)
            for name, settings in (
                ("missing_token", {"authenticated": False}),
                ("incorrect_token", {"extra_headers": {"X-AMPC-Token": "0" * 64}}),
                ("foreign_host", {"extra_headers": {"Host": "foreign.invalid"}}),
                ("foreign_origin", {"origin": "https://foreign.invalid"}),
            ):
                self.check(
                    "http.reject." + name,
                    lambda settings=settings: self._status("GET", "/api/config", 403, **settings),
                )
            self.check(
                "http.reject.post_without_origin",
                lambda: self._status("POST", "/api/clear", 403, body=b"", origin=None),
            )
            self.check(
                "http.reject.duplicate_host",
                lambda: self._duplicate_header("Host", [self.netloc, self.netloc]),
            )
            self.check(
                "http.reject.duplicate_token",
                lambda: self._duplicate_header("X-AMPC-Token", [self.token, self.token]),
            )
            self.check(
                "http.reject.duplicate_length",
                lambda: self._duplicate_header(
                    "Content-Length", ["0", "0"], method="POST", path="/api/clear", expected=400
                ),
            )
            self.check(
                "http.reject.transfer_encoding",
                lambda: self._status(
                    "POST", "/api/jobs", 400, body=b"", extra_headers={"Transfer-Encoding": "chunked"}
                ),
            )
            self.check(
                "http.reject.oversized_upload_before_body",
                lambda: self._status(
                    "POST",
                    "/api/jobs",
                    413,
                    body=b"",
                    extra_headers={"Content-Length": str(128 * 1024 * 1024 + 1)},
                ),
            )

            def encrypt_and_download():
                issued = self._issue_http_key()
                job = self._wait_job(
                    self._upload_http(
                        "encrypt",
                        self.source.read_bytes(),
                        key_id=issued["key_id"],
                    )
                )
                require(job["result"].get("authenticated") is True, "HTTP encryption did not authenticate.")
                ciphertext = self._status("GET", "/api/jobs/" + job["id"] + "/download", 200)
                require(ciphertext.startswith(b"AMPCPRO6"), "HTTP output has an unexpected format.")
                self._clear_http()
                return ciphertext, issued["recovery_key"]

            ciphertext, recovery_key = self.check("http.encrypt_and_download", encrypt_and_download)

            def wrong_password():
                job = self._wait_job(
                    self._upload_http("decrypt", ciphertext, password=WRONG_PASSWORD), "failed"
                )
                self._status("GET", "/api/jobs/" + job["id"] + "/download", 409)
                require(
                    recovery_key not in str(job) and WRONG_PASSWORD not in str(job),
                    "HTTP disclosed a test secret.",
                )
                self._clear_http()

            self.check("http.wrong_password_has_no_download", wrong_password)

            def decrypt_and_download():
                job = self._wait_job(self._upload_http("decrypt", ciphertext, password=recovery_key))
                recovered = self._status("GET", "/api/jobs/" + job["id"] + "/download", 200)
                require(
                    hashlib.sha256(recovered).hexdigest() == self.source_digest,
                    "HTTP recovery changed bytes.",
                )
                self._clear_http()
                self.report["artifacts"].append(
                    {
                        "configuration": "http.fixed",
                        "ciphertext_sha256": hashlib.sha256(ciphertext).hexdigest(),
                        "recovered_sha256": hashlib.sha256(recovered).hexdigest(),
                        "ciphertext_bytes": len(ciphertext),
                    }
                )

            self.check("http.decrypt_exact_download", decrypt_and_download)

            def verify_without_download():
                job = self._wait_job(self._upload_http("verify", ciphertext, password=recovery_key))
                require(job["result"].get("verified") is True, "HTTP full verification did not succeed.")
                self._status("GET", "/api/jobs/" + job["id"] + "/download", 409)
                self._clear_http()

            self.check("http.verify_without_plaintext_download", verify_without_download)
            if self.chromium is not None:
                self.check("browser.local_encrypt_and_recover", self._browser_journey)

            def cancel():
                job = self._upload_http("encrypt", bytes(4 << 20))
                self._status("POST", "/api/jobs/" + job["id"] + "/cancel", 202, body=b"")
                job = self._wait_job(job, "cancelled")
                self._status("GET", "/api/jobs/" + job["id"] + "/download", 409)
                self._clear_http()

            self.check("http.cancellation_cleans_job", cancel)
            self.check("http.shutdown_during_partial_upload_cleans_workspace", self._partial_upload_shutdown)
        finally:
            process = getattr(self, "server_process", None)
            if process is not None and process.poll() is None:
                if getattr(self, "token", ""):
                    with suppress(OSError, VerificationFailure):
                        self._status("POST", "/api/shutdown", 200, body=b"")
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
            reader = getattr(self, "reader", None)
            if reader is not None:
                reader.join(timeout=2)
            if process is not None and process.stdout is not None:
                process.stdout.close()
            self.token = ""

    def _partial_upload_shutdown(self) -> None:
        partial = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        self.report["counters"]["http_requests"] += 1
        self.save()
        key_id = self._issue_http_key()["key_id"]
        try:
            partial.putrequest("POST", "/api/jobs")
            partial.putheader("X-AMPC-Token", self.token)
            partial.putheader("Origin", self.origin)
            partial.putheader("X-AMPC-Options", self._encoded_options("encrypt", "incomplete.bin", key_id=key_id))
            partial.putheader("Content-Length", "4096")
            partial.endheaders()
            partial.send(b"partial")
            deadline = time.monotonic() + 5
            while True:
                config = json.loads(self._status("GET", "/api/config", 200))
                if (config.get("job") or {}).get("status") == "receiving":
                    break
                require(time.monotonic() < deadline, "Partial upload did not reach receiving state.")
                time.sleep(0.05)
            self._status("POST", "/api/shutdown", 200, body=b"")
            self.server_process.wait(timeout=20)
            require(self.server_process.returncode == 0, "Graceful server shutdown returned an error.")
            require(
                not list(self.server_temporary.glob("ampc-studio-*")), "Shutdown left a private workspace."
            )
        finally:
            partial.close()

    def run(self) -> None:
        try:
            with tempfile.TemporaryDirectory(prefix="ampc-release-validation-") as directory:
                root = Path(directory)
                self.working = root / "carpeta de validación"
                self.working.mkdir(mode=0o700)
                self.server_temporary = root / "server-temporary"
                self.server_temporary.mkdir(mode=0o700)
                for name in ("TMPDIR", "TEMP", "TMP"):
                    self.environment[name] = str(self.server_temporary)
                self.secret = root / "private-recovery-key"
                self.wrong_secret = root / "private-wrong-password"
                self.wrong_secret.write_text(WRONG_PASSWORD + "\n", encoding="utf-8")
                self.wrong_secret.chmod(0o600)
                self.secret_args = ["--password-file", str(self.secret)]
                self.source = self.working / "entrada de prueba ñ.bin"
                self.source.write_bytes(bytes(range(256)) * 257 + b"AMPC release validation\x00\xff")
                self.source_digest = digest_file(self.source)
                self.report["source_sha256"] = self.source_digest
                self.report["source_bytes"] = self.source.stat().st_size
                self.save()
                self._cli_scenarios()
                self._http_scenarios()
                require(not list(self.working.glob(".ampc-*.tmp")), "Validation left a staged output.")
            self.report["status"] = "passed"
        except BaseException as exc:
            self.report["status"] = "failed"
            self.report["failure_type"] = type(exc).__name__
            if isinstance(exc, VerificationFailure):
                self.report["failure_reason"] = str(exc)
            raise
        finally:
            self.report["completed_utc"] = timestamp()
            self.report.pop("current_check", None)
            self.report["passed_checks"] = sum(check["passed"] for check in self.report["checks"])
            self.report["failed_checks"] = sum(not check["passed"] for check in self.report["checks"])
            self.save()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--executable", type=Path, default=ROOT / "dist" / "ampc-studio" / "ampc-studio")
    parser.add_argument("--output", type=Path, default=ROOT / "results" / "v3_release_validation.json")
    parser.add_argument("--timeout", type=float, default=60)
    parser.add_argument("--chromium", type=Path, help="Ejecutar también el flujo en Chromium con Playwright")
    parser.add_argument(
        "--provisional", action="store_true", help="Label wrapper checks as development evidence only"
    )
    args = parser.parse_args()
    if args.provisional and args.output.name == "v3_release_validation.json":
        parser.error("A provisional run requires a separate output filename.")
    if not 5 <= args.timeout <= 300:
        parser.error("The timeout must be between 5 and 300 seconds.")
    try:
        validator = ReleaseValidator(args.executable, args.output, args.provisional, args.timeout, args.chromium)
        validator.run()
    except KeyboardInterrupt:
        print("Validation interrupted; incremental evidence was retained.", flush=True)
        return 130
    except Exception as exc:  # noqa: BLE001 -- Never print raw exceptions containing process output or tokens.
        print(f"Validation failed ({type(exc).__name__}); inspect the structured report.", flush=True)
        return 1
    print(f"Validation passed: {validator.report['passed_checks']} checks.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
