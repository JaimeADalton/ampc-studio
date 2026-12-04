"""CLI regression tests for local file and recovery-key operations."""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

try:
    from ampc_studio import cli
except ImportError:
    cli = None


class CLITests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(cli, "La interfaz de consola debe estar disponible")
        self.tmp = tempfile.TemporaryDirectory(prefix="ampc-cli-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def call(self, arguments):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(arguments)
        return code, out.getvalue(), err.getvalue()

    def secret_file(self, value=b"Una frase larga de prueba\r\n"):
        path = self.root / "secret"
        path.write_bytes(value)
        path.chmod(0o600)
        return path

    def test_cleartext_password_argument_is_not_supported(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            cli.main(["encrypt", "source", "target", "--password", "visible-secret"])
        self.assertEqual(raised.exception.code, 2)

    def test_confirmation_mismatch_is_controlled(self):
        class Terminal(io.StringIO):
            def isatty(self):
                return True

        terminal = Terminal()
        with (
            patch.object(cli.sys, "stdin", Terminal()),
            redirect_stderr(terminal),
            patch("getpass.getpass", return_value="entrada de confirmación incorrecta"),
        ):
            code = cli.main(["encrypt", "source", "target"])
        self.assertEqual(code, 2)
        self.assertIn("no coincide", terminal.getvalue())
        self.assertNotIn("entrada de confirmación incorrecta", terminal.getvalue())

    def test_noninteractive_encryption_requires_recovery_file(self):
        code, out, err = self.call(["encrypt", "source", "target", "--json"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("--recovery-key-file", json.loads(err)["error"])

    def test_container_cannot_overwrite_recovery_key(self):
        path = self.root / "key-and-target"
        code, out, err = self.call([
            "encrypt", "source", str(path), "--overwrite", "--recovery-key-file", str(path), "--json",
        ])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("archivos distintos", json.loads(err)["error"])
        self.assertFalse(path.exists())

    def test_private_password_file_strips_one_crlf(self):
        path = self.secret_file()
        args = cli._parser().parse_args(["verify", "file", "--password-file", str(path)])
        self.assertEqual(cli._password(args), "Una frase larga de prueba")

    def test_password_file_preserves_standalone_carriage_return(self):
        path = self.secret_file(b"Una frase larga de prueba\r")
        args = cli._parser().parse_args(["verify", "file", "--password-file", str(path)])
        self.assertEqual(cli._password(args), "Una frase larga de prueba\r")

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_public_password_file_rejected(self):
        path = self.secret_file()
        path.chmod(0o644)
        code, _out, err = self.call(["verify", "unused", "--password-file", str(path), "--json"])
        self.assertEqual(code, 2)
        self.assertIn("privado", json.loads(err)["error"])

    @unittest.skipUnless(os.name == "nt", "Windows permissions")
    def test_password_file_readable_by_everyone_rejected_before_reading(self):
        path = self.secret_file()
        subprocess.run(
            ["icacls.exe", str(path), "/grant", "*S-1-1-0:(R)"],
            check=True, capture_output=True,
        )
        with patch.object(cli.os, "read", wraps=os.read) as read:
            with self.assertRaisesRegex(cli.ValidationError, "privado"):
                cli._read_password_file(str(path))
            read.assert_not_called()

    @unittest.skipUnless(hasattr(os, "symlink"), "symlink support")
    def test_password_symlink_rejected(self):
        path = self.secret_file()
        link = self.root / "linked"
        link.symlink_to(path)
        code, _out, _err = self.call(["verify", "unused", "--password-file", str(link), "--json"])
        self.assertEqual(code, 2)

    def test_invalid_utf8_and_oversized_password_rejected(self):
        for content in (b"\xff", b"x" * 1027):
            with self.subTest(content_length=len(content)):
                path = self.secret_file(content)
                code, _out, err = self.call(["verify", "unused", "--password-file", str(path), "--json"])
                self.assertIn(code, (2, 4))
                self.assertFalse(json.loads(err)["ok"])

    def test_stdin_password_is_bounded_and_strips_newline(self):
        args = cli._parser().parse_args(["verify", "file", "--password-stdin"])
        with patch(
            "sys.stdin", types.SimpleNamespace(buffer=io.BytesIO(b"Clave desde una tuberia\nignored"))
        ):
            self.assertEqual(cli._password(args), "Clave desde una tuberia")

    def test_doctor_json_runs_real_primitives(self):
        code, out, err = self.call(["doctor", "--json"])
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertTrue(result["self_test_passed"])
        self.assertTrue(result["ok"])
        self.assertIn("backend", result)

    def test_unexpected_exception_does_not_leak_details(self):
        with patch.object(cli, "_doctor", side_effect=RuntimeError("private-exception-data")):
            code, out, err = self.call(["doctor", "--json"])
        self.assertEqual(code, 70)
        self.assertNotIn("private-exception-data", out + err)
        self.assertNotIn("Traceback", out + err)

    def test_default_starts_graphical_interface(self):
        with patch.object(cli, "_serve") as serve:
            code, _out, _err = self.call([])
        self.assertEqual(code, 0)
        serve.assert_called_once_with(port=0, open_browser=True)

    def test_port_validation(self):
        code, _out, _err = self.call(["gui", "--port", "70000"])
        self.assertEqual(code, 2)

    def service_result(self, operation="encrypt"):
        return {
            "operation": operation,
            "format": "AMPCPRO6",
            "profile": "protected",
            "mode": 1,
            "input_bytes": 15,
            "output_bytes": 128,
            "elapsed_seconds": 0.01,
            "warnings": [],
        }

    def test_encrypt_options_reach_service_and_json_contains_no_password(self):
        import ampc_studio

        secret = self.root / "private-recovery"
        stub = types.SimpleNamespace(encrypt_file=Mock(return_value=self.service_result()))
        with patch.object(ampc_studio, "service", stub, create=True):
            code, out, err = self.call(
                [
                    "encrypt",
                    "input",
                    "output",
                    "--overwrite",
                    "--recovery-key-file",
                    str(secret),
                    "--json",
                ]
            )
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["ok"])
        args, kwargs = stub.encrypt_file.call_args
        self.assertEqual(args[:2], ("input", "output"))
        key = secret.read_text().strip()
        self.assertRegex(key, r"^[0-9a-f]{64}$")
        self.assertEqual(args[2].text, key)
        self.assertEqual(json.loads(out)["recovery_key_file"], str(secret.resolve()))
        self.assertTrue({"mode", "profile", "kdf_profile"}.isdisjoint(kwargs))
        self.assertTrue(kwargs["overwrite"])
        self.assertNotIn(key, out + err)

    def test_removed_controls_and_commands_are_rejected(self):
        requests = (
            ["migrate", "input"],
            ["encrypt", "input", "--mode", "modular"],
            ["encrypt", "input", "--profile", "research"],
            ["encrypt", "input", "--kdf", "balanced"],
            ["encrypt", "input", "--password-file", "old-input"],
        )
        for request in requests:
            with self.subTest(request=request), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exit:
                cli.main(request)
            self.assertEqual(exit.exception.code, 2)

    def test_decrypt_verify_and_inspect_dispatch(self):
        import ampc_studio

        secret = self.secret_file()
        stub = types.SimpleNamespace(
            decrypt_file=Mock(return_value=self.service_result("decrypt")),
            verify_file=Mock(return_value={**self.service_result("verify"), "verified": True}),
            inspect_file=Mock(return_value={"format": "AMPCPRO6", "authenticated": False}),
        )
        with patch.object(ampc_studio, "service", stub, create=True):
            for command in ("decrypt", "verify"):
                arguments = [command, "source"] + (["dest"] if command == "decrypt" else [])
                code, out, err = self.call([*arguments, "--password-file", str(secret), "--json"])
                self.assertEqual(code, 0, err)
                self.assertTrue(json.loads(out)["ok"])
            with patch("getpass.getpass", side_effect=AssertionError("inspect must not request password")):
                code, out, err = self.call(["inspect", "source", "--json"])
            self.assertEqual(code, 0)
            self.assertFalse(json.loads(out)["authenticated"])
        stub.decrypt_file.assert_called_once()
        stub.verify_file.assert_called_once()
        stub.inspect_file.assert_called_once_with("source")

    def test_error_codes_from_service(self):
        import ampc_studio
        from ampc_studio.errors import (
            AMPCError,
            AuthenticationError,
            CancelledError,
            FormatError,
            OutputExistsError,
            ResourceLimitError,
            ValidationError,
        )

        secret = self.secret_file()
        errors = [
            (AuthenticationError("integridad"), 3),
            (ResourceLimitError("recursos"), 4),
            (OutputExistsError("destino"), 5),
            (ValidationError("argumento"), 2),
            (FormatError("formato"), 2),
            (AMPCError("aplicación"), 1),
            (PermissionError("acceso"), 6),
            (CancelledError("cancelado"), 130),
        ]
        for error, expected in errors:
            with self.subTest(error_type=type(error).__name__):
                stub = types.SimpleNamespace(verify_file=Mock(side_effect=error))
                with patch.object(ampc_studio, "service", stub, create=True):
                    code, out, err = self.call(["verify", "file", "--password-file", str(secret), "--json"])
                self.assertEqual(code, expected)
                self.assertFalse(json.loads(err)["ok"])
                self.assertEqual(out, "")

    def test_getpass_echo_fallback_is_rejected(self):
        import getpass

        with patch("getpass.getpass", side_effect=getpass.GetPassWarning("echo unavailable")):
            code, _out, err = self.call(["verify", "source", "--json"])
        self.assertEqual(code, 2)
        self.assertIn("terminal privada", json.loads(err)["error"])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFO")
    def test_password_fifo_rejected_without_open(self):
        path = self.root / "pipe"
        os.mkfifo(path)
        with patch("ampc_studio.cli.os.open", side_effect=AssertionError("must not open FIFO")):
            code, _out, _err = self.call(["verify", "source", "--password-file", str(path), "--json"])
        self.assertEqual(code, 2)

    def test_password_stdin_limit(self):
        with patch("sys.stdin", types.SimpleNamespace(buffer=io.BytesIO(b"x" * 4096))):
            code, _out, _err = self.call(["verify", "source", "--password-stdin", "--json"])
        self.assertEqual(code, 2)

    def test_real_cli_encrypt_inspect_verify_decrypt_and_bad_password(self):
        secret = self.root / "private-recovery"
        source, encrypted, recovered = (self.root / name for name in ("plain", "sealed", "recovered"))
        source.write_bytes(bytes(range(256)) + b"\x00")
        commands = (
            ["encrypt", str(source), str(encrypted), "--recovery-key-file", str(secret)],
            ["inspect", str(encrypted)],
            ["verify", str(encrypted), "--password-file", str(secret)],
            ["decrypt", str(encrypted), str(recovered), "--password-file", str(secret)],
        )
        for arguments in commands:
            with self.subTest(command=arguments[0]):
                code, out, err = self.call([*arguments, "--json"])
                self.assertEqual(code, 0, err)
                self.assertTrue(json.loads(out)["ok"])
                self.assertEqual(err, "")
        self.assertEqual(recovered.read_bytes(), source.read_bytes())
        wrong_secret = self.secret_file(b"0" * 64)
        code, out, err = self.call(["verify", str(encrypted), "--password-file", str(wrong_secret), "--json"])
        self.assertEqual(code, 3)
        self.assertEqual(out, "")
        self.assertFalse(json.loads(err)["ok"])


if __name__ == "__main__":
    unittest.main()
