"""Public file API regression tests for the recovered implementation."""

from __future__ import annotations

import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from ampc_studio.errors import (
    AuthenticationError,
    CancelledError,
    FormatError,
    OutputExistsError,
    ResourceLimitError,
    ValidationError,
)

try:
    from ampc_studio import format6, service
except ImportError:
    service = None


RECOVERY_KEY = format6.RecoveryKey()
PASSWORD = RECOVERY_KEY.text


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(service, "El servicio debe estar disponible")
        self.tmp = tempfile.TemporaryDirectory(prefix="ampc-service-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / "original"
        self.source.write_bytes(b"Texto binario privado\x00\xff" * 10)
        self.encrypted = self.root / "sealed.ampc"
        self.recovered = self.root / "recovered"

    def test_roundtrip_and_original_preserved(self):
        original = self.source.read_bytes()
        encrypted = self.encrypted
        recovered = self.recovered
        result = service.encrypt_file(
            self.source, encrypted, RECOVERY_KEY
        )
        self.assertEqual(result["operation"], "encrypt")
        self.assertEqual(result["input_bytes"], len(original))
        decoded = service.decrypt_file(encrypted, recovered, PASSWORD)
        self.assertEqual(decoded["operation"], "decrypt")
        self.assertEqual(recovered.read_bytes(), original)
        self.assertEqual(self.source.read_bytes(), original)
        if os.name == "posix":
            self.assertEqual(recovered.stat().st_mode & 0o777, 0o600)

    def test_verify_and_inspect_do_not_create_plaintext(self):
        service.encrypt_file(self.source, self.encrypted, RECOVERY_KEY)
        before = sorted(p.name for p in self.root.iterdir())
        inspected = service.inspect_file(self.encrypted)
        self.assertFalse(inspected["authenticated"])
        verified = service.verify_file(self.encrypted, PASSWORD)
        self.assertTrue(verified["verified"])
        self.assertTrue(verified["authenticated"])
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), before)

    def test_wrong_password_preserves_existing_output(self):
        service.encrypt_file(self.source, self.encrypted, RECOVERY_KEY)
        self.recovered.write_bytes(b"previous contents")
        with self.assertRaises(AuthenticationError):
            service.decrypt_file(self.encrypted, self.recovered, "0" * 64, overwrite=True)
        self.assertEqual(self.recovered.read_bytes(), b"previous contents")
        self.assertFalse(list(self.root.glob(".ampc-*.tmp")))

    def test_truncated_final_never_publishes_plaintext(self):
        service.encrypt_file(self.source, self.encrypted, RECOVERY_KEY)
        self.encrypted.write_bytes(self.encrypted.read_bytes()[:-1])
        with self.assertRaises(FormatError):
            service.decrypt_file(self.encrypted, self.recovered, PASSWORD)
        self.assertFalse(self.recovered.exists())
        self.assertFalse(list(self.root.glob(".ampc-*.tmp")))

    def test_changed_final_tag_preserves_existing_plaintext_target(self):
        service.encrypt_file(self.source, self.encrypted, RECOVERY_KEY, overwrite=True)
        damaged = bytearray(self.encrypted.read_bytes())
        damaged[-1] ^= 1
        self.encrypted.write_bytes(damaged)
        self.recovered.write_bytes(b"previous contents")
        with self.assertRaises(AuthenticationError):
            service.decrypt_file(self.encrypted, self.recovered, PASSWORD, overwrite=True)
        self.assertEqual(self.recovered.read_bytes(), b"previous contents")
        self.assertFalse(list(self.root.glob(".ampc-*.tmp")))

    def test_service_rejects_hardlink_and_symlink_aliases(self):
        hardlink = self.root / "hardlink"
        symlink = self.root / "symlink"
        os.link(self.source, hardlink)
        symlink.symlink_to(self.source)
        for target in (hardlink, symlink):
            with self.subTest(target=target.name), self.assertRaises(ValidationError):
                service.encrypt_file(self.source, target, RECOVERY_KEY, overwrite=True)
        with self.assertRaises(ValidationError):
            service.encrypt_file(symlink, self.encrypted, RECOVERY_KEY)
        self.assertFalse(self.encrypted.exists())

    def test_empty_file_roundtrip(self):
        self.source.write_bytes(b"")
        service.encrypt_file(self.source, self.encrypted, RECOVERY_KEY)
        result = service.decrypt_file(self.encrypted, self.recovered, PASSWORD)
        self.assertEqual(self.recovered.read_bytes(), b"")
        self.assertEqual(result["output_bytes"], 0)

    def test_existing_destination_and_same_file_rejected(self):
        self.recovered.write_bytes(b"existing")
        with self.assertRaises(OutputExistsError):
            service.encrypt_file(self.source, self.recovered, RECOVERY_KEY)
        with self.assertRaises(ValidationError):
            service.encrypt_file(self.source, self.source, RECOVERY_KEY, overwrite=True)

    def test_cancel_before_and_during_operation(self):
        cancel = threading.Event()
        cancel.set()
        with self.assertRaises(CancelledError):
            service.encrypt_file(self.source, self.encrypted, RECOVERY_KEY, cancel=cancel)
        self.assertFalse(self.encrypted.exists())
        cancel.clear()

        def progress(done, total):
            if done:
                cancel.set()

        with self.assertRaises(CancelledError):
            service.encrypt_file(self.source, self.encrypted, RECOVERY_KEY, cancel=cancel, progress=progress)
        self.assertFalse(self.encrypted.exists())
        self.assertFalse(list(self.root.glob(".ampc-*.tmp")))

    def test_source_changes_prevent_publication(self):
        def progress(done, total):
            if done:
                self.source.write_bytes(b"changed data")

        with self.assertRaises(ValidationError):
            service.encrypt_file(self.source, self.encrypted, RECOVERY_KEY, progress=progress)
        self.assertFalse(self.encrypted.exists())

    def test_resource_limit_precedes_kdf(self):
        with (
            patch("ampc_studio.format6.MAX_PLAINTEXT_BYTES", 10),
            patch("ampc_studio.format6._derive_keys", side_effect=AssertionError("KDF must not execute")),
            self.assertRaises(ResourceLimitError),
        ):
            service.encrypt_file(self.source, self.encrypted, RECOVERY_KEY)
        self.assertFalse(self.encrypted.exists())

    def test_unsupported_input_is_explicit_and_never_reinterpreted(self):
        with self.assertRaises(FormatError) as raised:
            service.decrypt_file(self.source, self.recovered, PASSWORD)
        self.assertIn("AMPCPRO6", str(raised.exception))
        self.assertFalse(self.recovered.exists())
        with self.assertRaises(FormatError):
            service.inspect_file(self.source)

    def test_results_do_not_contain_secrets(self):
        result = service.encrypt_file(self.source, self.encrypted, RECOVERY_KEY)
        self.assertNotIn(PASSWORD, str(result))
        self.assertNotIn("key", result)
        self.assertGreaterEqual(result["elapsed_seconds"], 0)


class RealServiceTests(unittest.TestCase):
    def test_actual_kdf_and_file_publication(self):
        self.assertIsNotNone(service, "El servicio debe estar disponible")
        with tempfile.TemporaryDirectory(prefix="ampc-real-service-") as directory:
            root = Path(directory)
            source, encrypted, recovered = (root / name for name in ("plain", "sealed", "recovered"))
            source.write_bytes(b"KDF and disk integration")
            service.encrypt_file(source, encrypted, RECOVERY_KEY)
            service.decrypt_file(encrypted, recovered, PASSWORD)
            self.assertEqual(recovered.read_bytes(), source.read_bytes())
            self.assertTrue(service.verify_file(encrypted, PASSWORD)["verified"])


if __name__ == "__main__":
    unittest.main()
