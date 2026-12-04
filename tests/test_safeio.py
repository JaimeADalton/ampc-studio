"""Tests for private and atomic filesystem operations."""

from __future__ import annotations

import errno
import io
import os
import re
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from ampc_studio import sealed
from ampc_studio.errors import OutputExistsError, ValidationError

try:
    from ampc_studio import safeio
except ImportError:
    safeio = None


class CloseFailure:
    def __init__(self, wrapped):
        self.wrapped = wrapped

    @property
    def closed(self):
        return self.wrapped.closed

    def close(self):
        self.wrapped.close()
        raise OSError(errno.ENOSPC, "simulated full disk during close")


class SafeIOTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(safeio, "El módulo de archivos debe estar disponible")
        self.tmp = tempfile.TemporaryDirectory(prefix="ampc-safeio-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_commit_is_explicit_atomic_and_private(self):
        destination = self.root / "output"
        with safeio.AtomicOutput(destination) as writer:
            writer.file.write(b"private data")
            self.assertFalse(destination.exists())
            writer.commit()
        self.assertEqual(destination.read_bytes(), b"private data")
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)
        self.assertFalse(list(self.root.glob(".ampc-*.tmp")))

    @unittest.skipUnless(os.name == "nt", "Windows DACL guarantee")
    def test_windows_outputs_exclude_inherited_everyone_access(self):
        subprocess.run(
            ["icacls.exe", str(self.root), "/grant", "*S-1-1-0:(OI)(CI)(RX)"],
            check=True, capture_output=True,
        )

        def descriptor(path):
            report = self.root / "security.acl"
            subprocess.run(
                ["icacls.exe", str(path), "/save", str(report)], check=True, capture_output=True,
            )
            return report.read_text(encoding="utf-16-le")

        destination = self.root / "output"
        destination.write_bytes(b"synthetic fixture")
        public_grant = re.compile(r"\(A;[^)]*;;;WD\)")
        self.assertRegex(descriptor(destination), public_grant)

        for overwrite in (True, False):
            with self.subTest(overwrite=overwrite):
                if not overwrite:
                    destination = self.root / "exclusive"
                with safeio.AtomicOutput(destination, overwrite=overwrite) as writer:
                    writer.file.write(b"synthetic plaintext")
                    writer.file.flush()
                    temporary = next(self.root.glob(".ampc-*.tmp"))
                    self.assertIn("D:P", descriptor(temporary))
                    self.assertNotRegex(descriptor(temporary), public_grant)
                    writer.commit()
                self.assertIn("D:P", descriptor(destination))
                self.assertNotRegex(descriptor(destination), public_grant)
                self.assertEqual(destination.read_bytes(), b"synthetic plaintext")

    @unittest.skipUnless(os.name == "posix", "POSIX permission guarantee")
    def test_restrictive_umask_still_produces_owner_readable_file(self):
        destination = self.root / "output"
        previous_umask = os.umask(0o777)
        try:
            with safeio.AtomicOutput(destination) as writer:
                writer.file.write(b"owner-readable result")
                writer.commit()
        finally:
            os.umask(previous_umask)
        self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)

    def test_failure_preserves_preexisting_predictable_temporary(self):
        predictable = self.root / "output.tmp"
        predictable.write_bytes(b"another file")
        with self.assertRaises(RuntimeError), safeio.AtomicOutput(self.root / "output") as writer:
            writer.file.write(b"partial plaintext")
            raise RuntimeError("test cancellation")
        self.assertEqual(predictable.read_bytes(), b"another file")
        self.assertFalse((self.root / "output").exists())
        self.assertFalse(list(self.root.glob(".ampc-*.tmp")))

    def test_same_input_output_and_hardlink_rejected(self):
        source = self.root / "input"
        source.write_bytes(b"preserve")
        alias = self.root / "alias"
        os.link(source, alias)
        for target in (source, alias):
            with (
                self.subTest(target=target.name),
                self.assertRaises(ValidationError),
                safeio.AtomicOutput(target, source=source, overwrite=True),
            ):
                pass
        self.assertEqual(source.read_bytes(), b"preserve")

    @unittest.skipUnless(os.name == "posix", "POSIX allows unlinking an open input")
    def test_opened_source_identity_survives_source_path_replacement(self):
        source = self.root / "input"
        alias = self.root / "original-alias"
        source.write_bytes(b"original bytes")
        os.link(source, alias)
        with safeio.open_source(source) as (_opened, before):
            source.unlink()
            source.write_bytes(b"replacement path contents")
            with (
                self.assertRaises(ValidationError),
                safeio.AtomicOutput(
                    alias,
                    source=source,
                    source_identity=(before.st_dev, before.st_ino),
                    overwrite=True,
                ),
            ):
                pass
        self.assertEqual(alias.read_bytes(), b"original bytes")

    def test_existing_destination_is_conserved(self):
        target = self.root / "output"
        target.write_bytes(b"preserve")
        with self.assertRaises(OutputExistsError), safeio.AtomicOutput(target):
            pass
        self.assertEqual(target.read_bytes(), b"preserve")

    def test_force_publishes_private_replacement(self):
        target = self.root / "output"
        target.write_bytes(b"old")
        target.chmod(0o644)
        with safeio.AtomicOutput(target, overwrite=True) as writer:
            writer.file.write(b"new")
            self.assertEqual(target.read_bytes(), b"old")
            writer.commit()
        self.assertEqual(target.read_bytes(), b"new")
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

    def test_symlink_destination_and_predictable_symlink(self):
        victim = self.root / "victim"
        victim.write_bytes(b"preserve")
        target = self.root / "output"
        target.symlink_to(victim)
        with self.assertRaises(ValidationError), safeio.AtomicOutput(target, overwrite=True):
            pass
        target.unlink()
        (self.root / "output.tmp").symlink_to(victim)
        with safeio.AtomicOutput(target) as writer:
            writer.file.write(b"new")
            writer.commit()
        self.assertEqual(victim.read_bytes(), b"preserve")

    def test_race_during_link_preserves_other_writer(self):
        destination = self.root / "output"
        original_link = os.link

        def racing_link(*args, **kwargs):
            destination.write_bytes(b"other writer")
            return original_link(*args, **kwargs)

        with safeio.AtomicOutput(destination) as writer:
            writer.file.write(b"our result")
            with (
                patch.object(safeio.os, "link", side_effect=racing_link),
                self.assertRaises(OutputExistsError),
            ):
                writer.commit()
        self.assertEqual(destination.read_bytes(), b"other writer")

    def test_fsync_failure_preserves_destination(self):
        destination = self.root / "output"
        destination.write_bytes(b"original")
        with self.assertRaises(OSError), safeio.AtomicOutput(destination, overwrite=True) as writer:
            writer.file.write(b"replacement")
            with patch.object(safeio.os, "fsync", side_effect=OSError(errno.EIO, "I/O test")):
                writer.commit()
        self.assertEqual(destination.read_bytes(), b"original")
        self.assertFalse(list(self.root.glob(".ampc-*.tmp")))

    def test_close_failure_does_not_skip_cleanup(self):
        with self.assertRaises(OSError), safeio.AtomicOutput(self.root / "output") as writer:
            writer.file.write(b"private staged bytes")
            writer.file = CloseFailure(writer.file)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_fdopen_failure_does_not_leak_descriptor(self):
        descriptors = []

        def fail_fdopen(fd, *args, **kwargs):
            descriptors.append(fd)
            raise OSError(errno.ENOMEM, "stream allocation test")

        with (
            patch.object(safeio.os, "fdopen", side_effect=fail_fdopen),
            self.assertRaises(OSError),
            safeio.AtomicOutput(self.root / "output"),
        ):
            pass
        for fd in descriptors:
            with self.assertRaises(OSError):
                os.fstat(fd)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_input_fdopen_failure_does_not_leak_descriptor(self):
        source = self.root / "input"
        source.write_bytes(b"private contents")
        descriptors = []

        def fail_fdopen(fd, *args, **kwargs):
            descriptors.append(fd)
            raise OSError(errno.ENOMEM, "stream allocation test")

        with (
            patch.object(safeio.os, "fdopen", side_effect=fail_fdopen),
            self.assertRaises(OSError),
            safeio.open_source(source),
        ):
            pass
        for fd in descriptors:
            with self.assertRaises(OSError):
                os.fstat(fd)
        self.assertEqual(source.read_bytes(), b"private contents")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFO")
    def test_source_fifo_rejected_before_open(self):
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        with (
            patch.object(safeio.os, "open", side_effect=AssertionError("FIFO must not be opened")),
            self.assertRaises(ValidationError),
            safeio.open_source(fifo),
        ):
            pass

    def test_source_regular_size_and_stability(self):
        source = self.root / "source"
        source.write_bytes(b"initial")
        with safeio.open_source(source) as (handle, before):
            self.assertEqual(handle.read(), b"initial")
            safeio.ensure_source_unchanged(handle, before)
            source.write_bytes(b"changed bytes")
            with self.assertRaises(ValidationError):
                safeio.ensure_source_unchanged(handle, before)

    @unittest.skipUnless(os.name == "posix", "POSIX directory owner policy")
    def test_untrusted_sticky_directory_owner_rejected(self):
        fake_owner = os.getuid() + 1 if os.getuid() != -1 else 12345
        fake = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o1777, st_uid=fake_owner)
        with (
            patch.object(safeio.os, "fstat", return_value=fake),
            self.assertRaises(ValidationError),
            safeio.AtomicOutput(self.root / "output"),
        ):
            pass

    @unittest.skipUnless(os.name == "posix", "POSIX writable directory policy")
    def test_writable_nonsticky_directory_rejected(self):
        fake = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o777, st_uid=os.getuid())
        with (
            patch.object(safeio.os, "fstat", return_value=fake),
            self.assertRaises(ValidationError),
            safeio.AtomicOutput(self.root / "output"),
        ):
            pass


class SealedCopyTests(unittest.TestCase):
    def test_uneven_writes_and_reads_recover_the_file(self):
        data, stored = os.urandom(2 * sealed.PAGE_BYTES + 77), io.BytesIO()
        key = sealed.WorkingKey()
        writer = sealed.SealedWriter(stored, key)
        for start in range(0, len(data), 50001):
            self.assertEqual(writer.write(data[start : start + 50001]), len(data[start : start + 50001]))
        self.assertEqual(len(stored.getvalue()), len(data))
        self.assertNotEqual(stored.getvalue()[:32], data[:32])
        stored.seek(0)
        reader = sealed.SealedReader(stored, key)
        self.assertEqual(b"".join(iter(lambda: reader.read(33333), b"")), data)


class WorkspaceCleanupTests(unittest.TestCase):
    def test_next_session_removes_only_abandoned_folders(self):
        code = ("import os, sys; from ampc_studio.safeio import private_workspace as w\n"
                "f = w(); (f / 'job').mkdir(); (f / 'job' / 'input.bin').write_bytes(b'x'); print(f, flush=True)\n"
                "sys.stdin.read() if len(sys.argv) > 1 else None\nos._exit(1)")
        with tempfile.TemporaryDirectory() as base:
            environment = {**os.environ, **dict.fromkeys(("TMPDIR", "TEMP", "TMP", "XDG_RUNTIME_DIR"), base),
                           "PYTHONPATH": os.pathsep.join(sys.path), "PYTHONUTF8": "1"}

            def run(*arguments, **options):
                return subprocess.Popen([sys.executable, "-c", code, *arguments], env=environment, text=True,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, **options)

            alive = run("wait")
            try:
                busy = Path(alive.stdout.readline().strip())
                crashed = Path(run().communicate()[0].strip())
                self.assertTrue((crashed / "job" / "input.bin").exists())
                latest = Path(run().communicate()[0].strip())
                self.assertFalse(crashed.exists())
                self.assertTrue(latest.exists())
                self.assertTrue((busy / "job" / "input.bin").exists())
            finally:
                alive.communicate()


if __name__ == "__main__":
    unittest.main()
