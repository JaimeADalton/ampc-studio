"""Functional and authentication tests for AMPCPRO6."""

import hashlib
import io
import struct
import unittest
from unittest.mock import patch

from ampc_studio.errors import (
    AuthenticationError,
    CancelledError,
    FormatError,
    ResourceLimitError,
    ValidationError,
)

try:
    from ampc_studio import format6 as f
except ImportError:
    f = None

RECOVERY_KEY = f.RecoveryKey()
PASSWORD = RECOVERY_KEY.text


class FormatTests(unittest.TestCase):
    def enc(self, data=b"Private file", **kwargs):
        output = io.BytesIO()
        info = f.encrypt_stream(io.BytesIO(data), output, RECOVERY_KEY, **kwargs)
        self.assertEqual(info["output_bytes"], len(output.getvalue()))
        return output.getvalue()

    def dec(self, blob, password=PASSWORD, **kwargs):
        output = io.BytesIO()
        info = f.decrypt_stream(io.BytesIO(blob), output, password, **kwargs)
        self.assertTrue(info["authenticated"])
        return output.getvalue()

    def test_roundtrip_lengths(self):
        for size in (0, 1, 12, 16, 28, 32, 49, 255, 4096, 4097):
            with self.subTest(size=size):
                data = bytes(i % 256 for i in range(size))
                self.assertEqual(
                    self.dec(self.enc(data, chunk_size=4096)), data
                )

    def test_randomized_ciphertext(self):
        self.assertNotEqual(self.enc(), self.enc())

    def test_all_truncations(self):
        blob = self.enc(b"x")
        for end in range(len(blob)):
            with self.subTest(end=end), self.assertRaises((FormatError, AuthenticationError)):
                self.dec(blob[:end])

    def test_wrong_password_and_mutations(self):
        blob = self.enc()
        with self.assertRaises(AuthenticationError):
            self.dec(blob, "0" * 64)
        for offset in (16, 40, 70, 84, 115, 128, len(blob) - 1):
            broken = bytearray(blob)
            broken[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises((FormatError, AuthenticationError)):
                self.dec(bytes(broken))

    def test_auth_before_inner(self):
        broken = bytearray(self.enc())
        broken[130] ^= 1
        with (
            patch.object(f, "decrypt_inner", side_effect=AssertionError("unauthenticated inversion")),
            self.assertRaises(AuthenticationError),
        ):
            self.dec(bytes(broken))

    def test_all_unknown_kdf_ids_rejected_before_kdf(self):
        blob = self.enc()
        for identifier in range(256):
            if identifier == 4:
                continue
            damaged = bytearray(blob)
            damaged[11] = identifier
            with (
                patch.object(f, "_derive_keys", side_effect=AssertionError("unbounded KDF")),
                self.subTest(id=identifier),
                self.assertRaises(FormatError),
            ):
                self.dec(bytes(damaged))

    def test_invalid_header_fields_before_kdf(self):
        blob = self.enc()
        for position, value in ((0, 0), (8, 99), (9, 1), (10, 2), (15, 1), (83, 1)):
            broken = bytearray(blob)
            broken[position] = value
            with (
                patch.object(f, "_derive_keys", side_effect=AssertionError("KDF before parser")),
                self.assertRaises(FormatError),
            ):
                self.dec(bytes(broken))

    def test_global_size_bounds_and_trailing_data(self):
        blob = self.enc()
        for broken in (
            blob[:116] + struct.pack(">Q", 1) + blob[124:],
            blob + b"extra",
        ):
            with self.assertRaises(FormatError):
                self.dec(broken)
        with self.assertRaises(ResourceLimitError):
            self.dec(blob[:116] + struct.pack(">Q", 1 << 40) + blob[124:])

    def test_password_options_and_budget(self):
        for password in ("short", "a" * 12, "0" * 64, "ü" * 600, "\ud800" * 12, b""):
            with self.assertRaises(ValidationError):
                f.encrypt_stream(io.BytesIO(b"x"), io.BytesIO(), password)
        with self.assertRaises(ValidationError):
            self.enc(chunk_size=1)
        with self.assertRaises(ResourceLimitError):
            self.dec(self.enc(b"x" * 100), max_plaintext_bytes=99)

    def test_cancellation_and_inspect_without_kdf(self):
        def stop():
            raise CancelledError("Cancelled")

        with self.assertRaises(CancelledError):
            self.enc(cancel_check=stop)
        blob = self.enc()
        with patch.object(f, "_derive_keys", side_effect=AssertionError("inspection KDF")):
            self.assertFalse(f.inspect_header(blob[:84])["authenticated"])


class RealKDFTests(unittest.TestCase):
    def test_recovery_key_does_not_accept_a_chosen_value(self):
        with self.assertRaises(TypeError):
            f.RecoveryKey("a" * 64)
        with self.assertRaises(AttributeError):
            RECOVERY_KEY.text = "a" * 64
        sample = bytes(range(32)).hex()
        with patch.object(f.secrets, "token_hex", return_value=sample) as random:
            key = f.RecoveryKey()
        random.assert_called_once_with(32)
        self.assertEqual(key.text, sample)
        self.assertNotIn(sample, repr(key))

    def test_file_authentication_and_phases(self):
        self.assertIsNotNone(f)
        encrypted = io.BytesIO()
        recovered = io.BytesIO()
        phases = []
        def stage(name, record):
            phases.append((name, record))
        f.encrypt_stream(io.BytesIO(b"KDF real"), encrypted, RECOVERY_KEY, stage=stage)
        self.assertEqual(f.HEADER.unpack_from(encrypted.getvalue())[2:5], (3, 1, 4))
        self.assertEqual(phases, [
            ("header", None), ("derive", None), ("prepare", 1), ("transform", 1), ("manifest", None),
            *(("mix", i) for i in range(1, 8)), ("seal", None),
        ])
        phases.clear()
        f.decrypt_stream(io.BytesIO(encrypted.getvalue()), recovered, PASSWORD, stage=stage)
        self.assertEqual(recovered.getvalue(), b"KDF real")
        self.assertEqual(phases, [
            ("header", None), ("derive", None), ("authenticate", None),
            *(("unmix", i) for i in range(7, 0, -1)), ("inverse", 1), ("inverse", 2), ("manifest", None),
            ("authenticate_content", None),
        ])

    def test_trace_shows_the_real_blocks_of_the_file(self):
        from tools.audit_container import reference_feistel

        from ampc_studio.trace import JobTrace

        plain = bytes(range(100)) * 3
        encrypted, recovered = io.BytesIO(), io.BytesIO()
        traces = JobTrace(), JobTrace()
        f.encrypt_stream(io.BytesIO(plain), encrypted, RECOVERY_KEY, trace=traces[0])
        container = encrypted.getvalue()
        f.decrypt_stream(io.BytesIO(container), recovered, PASSWORD, trace=traces[1])
        keys = f._derive_keys(PASSWORD, container[:84])
        records_on_disk = reference_feistel(container[124:-128], keys.wide, inverse=True)
        for trace in traces:
            records = trace.summary()["records"]
            edges = [edge for pair in trace.summary()["times"] for edge in pair]
            self.assertEqual(edges, sorted(edges))
            self.assertEqual(records, [[12, 12], [3, 3]])  # File and manifest.
            for index in range(12):
                block = trace.block(0, index)
                offset = block["encoded_offset"]
                self.assertEqual(records_on_disk[offset : offset + 32], bytes.fromhex(block["stored"]))
                # The journey through the Feistel rounds ends in the bytes of the container.
                self.assertEqual(len(block["mix"]), 8)
                self.assertEqual(block["mix"][0], block["stored"])
                final, place = bytes.fromhex(block["mix"][-1]), block["places"][0]
                whole = 32 if len(block["places"]) == 1 else block["size"] // 2 - offset
                self.assertEqual(container[place : place + whole], final[:whole])
                self.assertEqual(container[124 : 124 + 32 - whole], final[whole:])
                for place, tag in block["seals"]:
                    self.assertTrue(container[place:].startswith(bytes.fromhex(tag)))
                self.assertEqual(len(block["seals"]), 3)
                self.assertEqual(bytes.fromhex(block["prefix"]), container[:124])
                # The pictures sample the real file before the first round and after the last one.
                half = block["size"] // 2
                cells = [side * half + k * half // 128 for side in (0, 1) for k in range(128)]
                final_file = container[124 + half : 124 + 2 * half] + container[124 : 124 + half]
                self.assertEqual(len(block["picture"]), 8)
                for picture, data in ((block["picture"][0], records_on_disk), (block["picture"][-1], final_file)):
                    self.assertEqual(bytes.fromhex(picture), bytes(data[cell] for cell in cells))
                start = block["source_offset"]
                visible = slice(max(0, start), start + 28)
                self.assertTrue(bytes.fromhex(block["plain"])[max(0, -start) :].startswith(plain[visible]))
                a, b, c, d = (int(value, 16) for value in block["matrix"])
                self.assertEqual((a * d - b * c) % 2**256, int(block["determinant"], 16))
            self.assertIsNone(trace.block(0, 12))
            self.assertIsNone(trace.block(2, 0))
        forward, backward = (trace.block(0, 5) for trace in traces)
        self.assertEqual(forward["rounds"], backward["rounds"][::-1])
        self.assertEqual(forward["positions"], backward["positions"])
        for name in ("mix", "seeds", "link", "previous", "places", "seals", "picture", "prefix"):
            self.assertEqual(forward[name], backward[name])
        # The sums shown for each byte must hold.
        for step in forward["rounds"]:
            states = [bytes.fromhex(state) for state in step["states"]]
            for phase, info in enumerate(step["passes"]):
                for i in range(32):
                    position = 31 - i if phase else i
                    beside = i + 1 if phase else i - 1
                    neighbour = states[phase + 1][beside] if 0 <= beside < 32 else info["edge"]
                    total = states[phase][i] + neighbour + info["masks"][i] + position + step["round"]
                    self.assertEqual(total % 256, info["mixed"][i])

    def test_trace_rejects_values_the_engine_did_not_produce(self):
        from ampc_studio.errors import AMPCError
        from ampc_studio.trace import JobTrace

        trace = JobTrace()
        f.encrypt_stream(io.BytesIO(b"real"), io.BytesIO(), RECOVERY_KEY, trace=trace)
        trace._records[0].coordinates[0] ^= 1
        with self.assertRaises(AMPCError):
            trace.block(0, 0)

    def test_trace_is_bounded(self):
        from ampc_studio import trace as module

        trace = module.JobTrace()
        with patch.object(module, "MAX_TRACED_BYTES", 5000):
            f.encrypt_stream(io.BytesIO(bytes(9000)), io.BytesIO(), RECOVERY_KEY, chunk_size=4096, trace=trace)
        self.assertEqual(len(trace.summary()["records"]), 1)
    def test_equal_file_prefixes_use_distinct_core_domains(self):
        prefix = bytes(4096)
        containers = []
        core_calls = []
        for plaintext in (prefix + b"A", prefix + b"B"):
            with patch.object(f, "encrypt_inner", wraps=f.encrypt_inner) as encrypt_inner:
                encrypted = io.BytesIO()
                f.encrypt_stream(
                    io.BytesIO(plaintext), encrypted, RECOVERY_KEY, chunk_size=4096,
                )
            core_calls.append(encrypt_inner.call_args_list[0])
            containers.append(encrypted.getvalue())

        first, second = core_calls
        # The first record has the same header and payload before random padding.
        payload_end = f.INNER.size + len(prefix)
        self.assertEqual(first.args[0][:payload_end], second.args[0][:payload_end])
        for parameter in (1, 2, 3):  # Key, nonce and diversifier.
            self.assertNotEqual(first.args[parameter], second.args[parameter])
        first_header, second_header = (f._parse_header(blob[: f.HEADER.size]) for blob in containers)
        self.assertNotEqual(first_header.salt, second_header.salt)
        record_start = f.HEADER.size + hashlib.sha256().digest_size + f.LENGTH.size
        self.assertNotEqual(
            containers[0][record_start : record_start + 32],
            containers[1][record_start : record_start + 32],
        )


if __name__ == "__main__":
    unittest.main()
