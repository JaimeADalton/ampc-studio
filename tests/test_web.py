"""HTTP boundary and privacy regression tests for the local web interface."""
from __future__ import annotations

import base64
import http.client
import io
import json
import os
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

try:
    from ampc_studio import web
except ImportError:
    web = None


class FakeService:
    def __init__(self):
        self.slow = False

    def _work(self, source, output, password, *, operation, progress=None, cancel=None, working_key=None, **kwargs):
        from ampc_studio.errors import AuthenticationError, CancelledError
        if password == "incorrecta":
            raise AuthenticationError("Contraseña incorrecta o archivo dañado.")
        data = Path(source).read_bytes()
        if operation == "encrypt":
            data = working_key.apply(0, data)
        if self.slow:
            for _ in range(200):
                if cancel and cancel.is_set():
                    raise CancelledError("Cancelado")
                time.sleep(0.005)
        if operation == "encrypt":
            plain = b"TEST" + data
        elif operation == "decrypt":
            plain = data[4:]
        else:
            plain = data
        if output:
            Path(output).write_bytes(working_key.apply(0, plain) if operation == "decrypt" else plain)
            Path(output).chmod(0o600)
        if progress:
            progress(len(data), len(data))
        return {"operation": operation, "format": "TEST", "profile": kwargs.get("profile", "protected"),
                "mode": kwargs.get("mode", 1), "input_bytes": len(data), "output_bytes": len(plain),
                "elapsed_seconds": 0.01, "warnings": [], "verified": operation == "verify"}

    def encrypt_file(self, source, destination, password, **kwargs):
        return self._work(source, destination, password, operation="encrypt", **kwargs)

    def decrypt_file(self, source, destination, password, **kwargs):
        return self._work(source, destination, password, operation="decrypt", **kwargs)

    def verify_file(self, source, password, **kwargs):
        return self._work(source, None, password, operation="verify", **kwargs)


class WebTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(web, "web debe existir")
        self.service = FakeService()
        self.server = web.create_server(service_module=self.service)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.close_application)
        self.token = self.server.state.token

    def request(self, method, path, body=b"", headers=None, authorized=True):
        incoming = {"Origin": self.server.origin}
        if authorized:
            incoming["X-AMPC-Token"] = self.token
        incoming.update(headers or {})
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        try:
            connection.request(method, path, body=body, headers=incoming)
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def job(self, payload=b"Prueba privada", **overrides):
        options = {"filename": "documento.bin", "operation": "encrypt"}
        options.update(overrides)
        if options["operation"] == "encrypt" and "key_id" not in options:
            options["key_id"] = self.issue_key()["key_id"]
        if options["operation"] in ("decrypt", "verify"):
            options.setdefault("password", "Credencial sintética de prueba")
        encoded = base64.b64encode(json.dumps(options).encode()).decode()
        status, _, body = self.request("POST", "/api/jobs", payload, {"X-AMPC-Options": encoded})
        return status, json.loads(body)

    def issue_key(self):
        status, headers, body = self.request("POST", "/api/recovery-key")
        self.assertEqual(status, 200)
        self.assertIn("no-store", headers["Cache-Control"])
        issued = json.loads(body)
        self.assertRegex(issued["recovery_key"], r"^[0-9a-f]{64}$")
        return issued

    def test_encryption_requires_a_fresh_issued_key(self):
        self.assertEqual(self.request("POST", "/api/recovery-key", authorized=False)[0], 403)
        first, current = self.issue_key(), self.issue_key()
        self.assertNotEqual(first["recovery_key"], current["recovery_key"])
        self.assertEqual(self.job(key_id=first["key_id"])[0], 409)
        self.assertEqual(self.job(key_id=current["key_id"], password="a" * 12)[0], 400)
        self.assertEqual(self.job(key_id=current["key_id"], password="0" * 64)[0], 400)
        status, job = self.job(key_id=current["key_id"])
        self.assertEqual(status, 202)
        self.assertEqual(self.wait_job(job["id"])["status"], "completed")
        _, _, config = self.request("GET", "/api/config")
        self.assertNotIn(current["recovery_key"].encode(), config)
        self.assertNotIn(current["key_id"].encode(), config)
        self.assertIsNone(self.server.state.pending_key)
        self.assertEqual(self.request("POST", "/api/clear")[0], 200)
        self.assertEqual(self.job(key_id=current["key_id"])[0], 409)

    def wait_job(self, job_id):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            status, _, body = self.request("GET", "/api/jobs/" + job_id)
            self.assertEqual(status, 200)
            job = json.loads(body)
            if job["status"] in ("completed", "failed", "cancelled"):
                return job
            time.sleep(0.01)
        self.fail("El trabajo no finalizó")

    def test_static_assets_have_security_headers(self):
        status, headers, body = self.request("GET", "/", authorized=False)
        self.assertEqual(status, 200)
        self.assertIn(b"AMPC", body)
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn(self.token.encode(), body)

    def test_token_is_required_and_compared_safely(self):
        self.assertEqual(self.request("GET", "/api/config", authorized=False)[0], 403)
        self.assertEqual(self.request("GET", "/api/config", headers={"X-AMPC-Token": "wrong"})[0], 403)
        self.assertEqual(self.request("GET", "/api/config", headers={"X-AMPC-Token": "é"})[0], 403)

    def test_foreign_origin_and_host_are_rejected(self):
        self.assertEqual(self.request("GET", "/api/config", headers={"Origin": "https://evil.example"})[0], 403)
        self.assertEqual(self.request("GET", "/api/config", headers={"Host": "evil.example"})[0], 403)
        self.assertEqual(self.request("GET", "/api/config", headers={"Sec-Fetch-Site": "cross-site"})[0], 403)

    def test_post_requires_origin(self):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        try:
            connection.request("POST", "/api/clear", headers={"X-AMPC-Token": self.token, "Content-Length": "0"})
            response = connection.getresponse()
            self.assertEqual(response.status, 403)
            response.read()
        finally:
            connection.close()

    def test_safe_get_without_origin_is_allowed(self):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        try:
            connection.request("GET", "/api/config", headers={"X-AMPC-Token": self.token})
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            response.read()
        finally:
            connection.close()

    def test_unsafe_paths_and_unknown_assets_are_rejected(self):
        for path in ("/../secret", "/assets/../../secret", "/api/nope", "/assets/not-found.js"):
            with self.subTest(path=path):
                self.assertIn(self.request("GET", path)[0], (400, 404))

    def test_real_upload_download_and_private_permissions(self):
        status, job = self.job()
        self.assertEqual(status, 202)
        result = self.wait_job(job["id"])
        self.assertEqual(result["status"], "completed")
        status, headers, content = self.request("GET", "/api/jobs/" + job["id"] + "/download")
        self.assertEqual(status, 200)
        self.assertEqual(content, b"TESTPrueba privada")
        self.assertIn("attachment", headers["Content-Disposition"])
        self.assertNotIn("password", json.dumps(result))
        if os.name == "posix":
            self.assertEqual(self.server.state.workspace.stat().st_mode & 0o777, 0o700)
            self.assertEqual(self.server.state.job.source.stat().st_mode & 0o777, 0o600)

    @unittest.skipUnless(os.name == "posix", "La prueba usa umask y permisos POSIX")
    def test_restrictive_umask_keeps_owned_upload_readable_and_private(self):
        observed = []
        original = self.service.encrypt_file

        def inspect_mode(source, destination, password, **kwargs):
            observed.append(Path(source).stat().st_mode & 0o777)
            return original(source, destination, password, **kwargs)

        previous = os.umask(0o777)
        try:
            with mock.patch.object(self.service, "encrypt_file", side_effect=inspect_mode):
                status, job = self.job()
                self.assertEqual(status, 202)
                result = self.wait_job(job["id"])
            self.assertEqual(observed, [0o600])
            self.assertEqual(result["status"], "completed")
        finally:
            os.umask(previous)

    def test_block_trace_requires_token_and_a_processed_block(self):
        _, job = self.job()
        self.wait_job(job["id"])
        path = "/api/jobs/" + job["id"] + "/blocks/0/0"
        self.assertEqual(self.request("GET", path, authorized=False)[0], 403)
        self.assertEqual(self.request("GET", path)[0], 404)

    def test_decrypt_trace_is_released_only_after_whole_file_authentication(self):
        from ampc_studio import format6, service

        plaintext = b"Contenido sintetico de una prueba de integridad." * 2
        encrypted = io.BytesIO()
        key = format6.RecoveryKey()
        password = key.text
        format6.encrypt_stream(io.BytesIO(plaintext), encrypted, key)
        complete = encrypted.getvalue()
        envelope_tag = len(complete) - format6.TAG_BYTES
        read_exact = format6._read_exact

        for succeeds in (False, True):
            with self.subTest(succeeds=succeeds):
                waiting, resume = threading.Event(), threading.Event()

                def pause_at_tag(source, count, *, waiting=waiting, resume=resume):
                    if source.tell() == envelope_tag and count == format6.TAG_BYTES:
                        waiting.set()
                        if not resume.wait(10):
                            raise AssertionError("La prueba no reanudó el descifrado.")
                    return read_exact(source, count)

                with (
                    mock.patch.object(self.service, "decrypt_file", side_effect=service.decrypt_file),
                    mock.patch.object(format6, "_read_exact", side_effect=pause_at_tag),
                ):
                    payload = complete if succeeds else complete[:-1] + bytes([complete[-1] ^ 1])
                    status, job = self.job(payload, operation="decrypt", password=password)
                    self.assertEqual(status, 202)
                    base = "/api/jobs/" + job["id"]
                    path = base + "/blocks/0/0"
                    try:
                        self.assertTrue(waiting.wait(10))
                        _, _, snapshot = self.request("GET", base)
                        running = json.loads(snapshot)
                        self.assertEqual(running["trace"]["records"], [])
                        self.assertFalse(running["trace_available"])
                        self.assertEqual(self.request("GET", path)[0], 409)
                        self.assertEqual(self.request("GET", base + "/download")[0], 409)
                    finally:
                        resume.set()
                    result = self.wait_job(job["id"])
                    self.assertEqual(result["status"], "completed" if succeeds else "failed")
                    self.assertEqual(result["trace_available"], succeeds)
                    accessed = self.server.state.job.last_access
                    code, _, body = self.request("GET", path)
                    self.assertEqual(code, 200 if succeeds else 404)
                    self.assertEqual(self.server.state.job.last_access, accessed)
                    if succeeds:
                        self.assertTrue(bytes.fromhex(json.loads(body)["plain"]).endswith(plaintext[:12]))
                    else:
                        self.assertIsNone(result["trace"])
                        self.assertEqual(self.request("GET", base + "/download")[0], 409)
                    self.assertEqual(self.request("POST", "/api/clear")[0], 200)

    def test_verify_has_no_download(self):
        status, job = self.job(operation="verify")
        self.assertEqual(status, 202)
        self.assertTrue(self.wait_job(job["id"])["result"]["verified"])
        self.assertEqual(self.request("GET", "/api/jobs/" + job["id"] + "/download")[0], 409)

    def test_password_error_does_not_leave_results(self):
        status, job = self.job(operation="decrypt", password="incorrecta")
        self.assertEqual(status, 202)
        result = self.wait_job(job["id"])
        self.assertEqual(result["status"], "failed")
        self.assertIsNone(result["result"])
        self.assertIsNone(self.server.state.job.trace)
        self.assertFalse(self.server.state.job.directory.exists())

    def test_rejects_retired_options_and_operations(self):
        for overrides in ({"profile": "research"}, {"kdf_profile": "balanced"}, {"mode": 2}, {"operation": "migrate"}):
            with self.subTest(overrides=overrides):
                self.assertEqual(self.job(**overrides)[0], 400)
                self.assertIsNone(self.server.state.job)

    def test_invalid_json_types_are_controlled(self):
        for options in ([], None, 1, {"password": []}, {"operation": 5}, {"filename": "\ud800"}):
            encoded = base64.b64encode(json.dumps(options).encode()).decode()
            with self.subTest(options=options):
                self.assertEqual(self.request("POST", "/api/jobs", b"x", {"X-AMPC-Options": encoded})[0], 400)

    def test_size_is_rejected_before_body_read(self):
        status, _, _ = self.request("POST", "/api/jobs", b"", {"Content-Length": str(129 * 1024 * 1024)})
        self.assertEqual(status, 413)

    def test_cancel_rejects_second_job_and_cleans_temporary(self):
        self.service.slow = True
        status, job = self.job()
        self.assertEqual(status, 202)
        self.assertEqual(self.job()[0], 409)
        self.assertEqual(self.request("POST", "/api/jobs/" + job["id"] + "/cancel")[0], 202)
        self.assertEqual(self.wait_job(job["id"])["status"], "cancelled")
        self.assertFalse(self.server.state.job.directory.exists())

    def test_clear_removes_finished_job(self):
        _, job = self.job()
        self.wait_job(job["id"])
        self.assertEqual(self.request("POST", "/api/clear")[0], 200)
        self.assertIsNone(self.server.state.job)

    def test_idle_results_expire_without_new_requests(self):
        _, job = self.job()
        self.wait_job(job["id"])
        with self.server.state.lock:
            self.server.state.job.last_access = time.monotonic() - web.RESULT_TTL_SECONDS - 5
        self.server.service_actions()
        self.assertIsNone(self.server.state.job)

    def test_readable_copies_are_sealed_on_disk(self):
        from ampc_studio import service

        secret = b"Texto privado de la prueba. " * 100
        self.service = self.server.state.service = service
        issued = self.issue_key()
        _, job = self.job(secret, key_id=issued["key_id"])
        self.assertEqual(self.wait_job(job["id"])["status"], "completed")
        _, _, sealed = self.request("GET", "/api/jobs/" + job["id"] + "/download")
        on_disk = [path.read_bytes() for path in self.server.state.workspace.rglob("*.bin")]
        self.request("POST", "/api/clear")
        _, job = self.job(sealed, operation="decrypt", password=issued["recovery_key"])
        self.assertEqual(self.wait_job(job["id"])["status"], "completed")
        _, _, restored = self.request("GET", "/api/jobs/" + job["id"] + "/download")
        self.assertEqual(restored, secret)
        on_disk += [path.read_bytes() for path in self.server.state.workspace.rglob("*.bin")]
        self.assertEqual(len(on_disk), 4)
        for data in on_disk:
            self.assertNotIn(b"Texto privado", data)

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0 and Path("/proc/net/tcp").read_text(),
                         "Necesita root y la tabla de conexiones de Linux")
    def test_other_accounts_cannot_use_a_leaked_token(self):
        attack = ("import sys, urllib.request as u, urllib.error as e\n"
                  "r = u.Request(sys.argv[1] + '/api/config', headers={'X-AMPC-Token': sys.argv[2]})\n"
                  "try: print(u.urlopen(r).status)\nexcept e.HTTPError as x: print(x.code)\n")
        for uid, expected in ((0, "200"), (65534, "403")):
            result = subprocess.run(["/usr/bin/python3", "-I", "-c", attack, self.server.origin, self.token],
                                    user=uid, cwd="/", capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout.strip(), expected)

    def test_close_removes_workspace(self):
        workspace = self.server.state.workspace
        self.server.close_application()
        self.assertFalse(workspace.exists())

    def test_disconnected_accept_response_keeps_running_job(self):
        original = web.Handler._json

        def disconnected(handler, status, data):
            if status == 202 and handler.path == "/api/jobs":
                raise BrokenPipeError("cliente desconectado")
            return original(handler, status, data)

        self.service.slow = True
        with mock.patch.object(web.Handler, "_json", disconnected), self.assertRaises(http.client.RemoteDisconnected):
            self.job()
        job = self.server.state.job
        self.assertIsNotNone(job)
        self.assertEqual(self.wait_job(job.id)["status"], "completed")
        self.assertTrue(job.output.exists())

    def test_upload_fdopen_failure_closes_reserved_descriptor(self):
        descriptors = []

        def failure(descriptor, *args, **kwargs):
            descriptors.append(descriptor)
            raise OSError("sin memoria para el búfer")

        with mock.patch.object(web.os, "fdopen", side_effect=failure):
            self.assertEqual(self.job()[0], 500)
        self.assertEqual(len(descriptors), 1)
        with self.assertRaises(OSError):
            os.fstat(descriptors[0])
        self.assertFalse(self.server.state.job.directory.exists())

    def test_download_fdopen_failure_closes_descriptor(self):
        _, job = self.job()
        self.wait_job(job["id"])
        descriptors = []

        def failure(descriptor, *args, **kwargs):
            descriptors.append(descriptor)
            raise OSError("sin memoria para el búfer")

        with mock.patch.object(web.os, "fdopen", side_effect=failure):
            self.assertEqual(self.request("GET", "/api/jobs/" + job["id"] + "/download")[0], 500)
        self.assertEqual(len(descriptors), 1)
        with self.assertRaises(OSError):
            os.fstat(descriptors[0])
        self.assertEqual(self.server.state.job.downloads, 0)

    def test_download_fstat_failure_closes_descriptor(self):
        _, job = self.job()
        self.wait_job(job["id"])
        descriptors = []

        def failure(descriptor):
            descriptors.append(descriptor)
            raise OSError("fstat no disponible")

        with mock.patch.object(web.os, "fstat", side_effect=failure):
            self.assertEqual(self.request("GET", "/api/jobs/" + job["id"] + "/download")[0], 500)
        self.assertEqual(len(descriptors), 1)
        with self.assertRaises(OSError):
            os.fstat(descriptors[0])
        self.assertEqual(self.server.state.job.downloads, 0)

    def test_closed_server_does_not_start_again(self):
        server = web.create_server(service_module=self.service)
        server.close_application()
        server.serve_forever()
        self.assertFalse(server._serving.is_set())

    def test_concurrent_close_waits_until_cleanup_finishes(self):
        entered = threading.Event()
        release = threading.Event()
        second_finished = threading.Event()
        original = self.server.state.close

        def slow_cleanup():
            entered.set()
            release.wait(timeout=5)
            original()

        def second_close():
            self.server.close_application()
            second_finished.set()

        with mock.patch.object(self.server.state, "close", slow_cleanup):
            first = threading.Thread(target=self.server.close_application)
            first.start()
            self.assertTrue(entered.wait(timeout=5))
            second = threading.Thread(target=second_close)
            second.start()
            try:
                self.assertFalse(second_finished.wait(timeout=0.05))
            finally:
                release.set()
                first.join(timeout=5)
                second.join(timeout=5)
        self.assertFalse(self.server.state.workspace.exists())


if __name__ == "__main__":
    unittest.main()
