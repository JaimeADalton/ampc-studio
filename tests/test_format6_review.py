"""Independent format and rejection checks for the AMPCPRO6 parser.

Fixtures use actual Feistel, HMAC and AMPC with fixed test-only keys.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import struct
import unittest
from unittest.mock import patch

from tools.audit_container import independent_keys, reference_feistel

from ampc_studio import algorithm
from ampc_studio import format6 as f
from ampc_studio.errors import AuthenticationError, FormatError, ResourceLimitError, ValidationError

PASSWORD = bytes(range(32)).hex()
RECOVERY_KEY = f.RecoveryKey()


def review_keys(password, header):
    return f._Keys(*independent_keys(password, header))


class Fixture:
    """Independent encoder for deliberately malformed authenticated bodies."""

    def __init__(self):
        self.block_size = 28
        self.header = struct.pack(
            ">8sBBBBI16s16s32sI",
            b"AMPCPRO6",
            6,
            3,
            1,
            4,
            4096,
            bytes(range(16)),
            bytes(range(16, 32)),
            bytes(range(32, 64)),
            0,
        )
        self.keys = review_keys(PASSWORD, self.header)
        self.header_tag = hmac.digest(self.keys.header, b"AMPC6/qIND/header" + self.header, "sha512")[:32]
        self.records = []
        self.plain = b""

    def append(
        self, payload, *, kind=1, magic=b"REC6", codec=0, reserved=0, declared_length=None, extra_blocks=0
    ):
        sequence = len(self.records)
        length = len(payload) if declared_length is None else declared_length
        body = struct.pack(">4sBBHQ", magic, kind, codec, reserved, length) + payload
        body += bytes((-len(body)) % self.block_size + extra_blocks * self.block_size)
        frame_key = hmac.digest(
            self.keys.inner, b"AMPC6/qIND/frame" + sequence.to_bytes(8, "big"), "sha512",
        )[:32]
        transformed = algorithm.encrypt_inner(
            body,
            frame_key,
            bytes(range(16, 32)),
            bytes(range(32, 64)),
            1,
            12,
        )
        self.records.append(struct.pack(">Q", len(transformed)) + transformed)
        return self

    def finish(self, plain, count=None):
        self.plain = plain
        count = len(self.records) if count is None else count
        return self.append(struct.pack(">QQ32s", len(plain), count, hashlib.sha256(plain).digest()), kind=2)

    def bytes(self, *, signed_plain=None):
        signed_plain = self.plain if signed_plain is None else signed_plain
        mixed = reference_feistel(b"".join(self.records) + bytes(256), self.keys.wide)
        base = self.header + self.header_tag + len(mixed).to_bytes(8, "big") + mixed
        tag = hmac.digest(
            self.keys.content,
            b"AMPC6/qIND/content" + signed_plain + base + len(signed_plain).to_bytes(8, "big"),
            "sha512",
        )
        return base + tag + hmac.digest(self.keys.envelope, b"AMPC6/qIND/envelope" + base + tag, "sha512")


class SmallReader(io.BytesIO):
    def __init__(self, data, maximum=7):
        super().__init__(data)
        self.maximum = maximum
        self.requests = []

    def read(self, count=-1):
        self.requests.append(count)
        if count < 0:
            raise AssertionError("The parser made an unbounded read")
        return super().read(min(count, self.maximum))


class ShortSink(io.BytesIO):
    def write(self, data):
        return super().write(data[:5])


class FormatReviewTests(unittest.TestCase):
    def decode(self, blob, **kwargs):
        output = io.BytesIO()
        result = f.decrypt_stream(io.BytesIO(blob), output, PASSWORD, **kwargs)
        self.assertEqual(result["input_bytes"], len(blob))
        self.assertEqual(result["output_bytes"], len(output.getvalue()))
        return output.getvalue()

    def test_independent_valid_record_fixtures(self):
        data = b"\x00\xffPrivate record" * 15
        fixture = Fixture().append(data).finish(data)
        self.assertEqual(self.decode(fixture.bytes()), data)
        self.assertEqual(self.decode(Fixture().finish(b"").bytes()), b"")

    def test_each_byte_mutation_is_rejected(self):
        blob = Fixture().append(b"private").finish(b"private").bytes()
        for position in range(len(blob)):
            altered = bytearray(blob)
            altered[position] ^= 1
            with (
                self.subTest(position=position),
                self.assertRaises((FormatError, AuthenticationError, ResourceLimitError)),
            ):
                self.decode(bytes(altered))

    def test_rejects_every_proper_prefix(self):
        blob = Fixture().append(b"x").finish(b"x").bytes()
        for end in range(len(blob)):
            with self.subTest(end=end), self.assertRaises((FormatError, AuthenticationError)):
                self.decode(blob[:end])

    def test_allowed_header_changes_still_require_authentication(self):
        fixture = Fixture().finish(b"")
        fields = list(f.HEADER.unpack(fixture.header))
        for position, replacement in ((5, 16384), (6, bytes(16))):
            changed = fields.copy()
            changed[position] = replacement
            altered = f.HEADER.pack(*changed) + fixture.bytes()[f.HEADER.size :]
            with (
                self.subTest(field=position),
                patch.object(f, "decrypt_inner", side_effect=AssertionError("Inner before header auth")),
                self.assertRaises(AuthenticationError),
            ):
                self.decode(altered)

    def test_excessive_global_length_rejected_before_payload_read(self):
        fixture = Fixture().finish(b"")
        for size in (0, 16, 64, 359, 361, 1 << 34):
            with self.subTest(body_size=size):
                source = io.BytesIO(fixture.header + fixture.header_tag + struct.pack(">Q", size))
                with self.assertRaises((FormatError, ResourceLimitError)):
                    f.decrypt_stream(source, io.BytesIO(), PASSWORD)
                self.assertEqual(source.tell(), 124)

    def test_record_reordering_duplication_omission_and_splicing(self):
        a, b = b"A" * 4096, b"B" * 4096
        good = Fixture().append(a).append(b).finish(a + b)
        other = Fixture().append(b).append(a).finish(b + a)
        variants = (
            [good.records[1], good.records[0], good.records[2]],
            [good.records[0], good.records[0], good.records[1], good.records[2]],
            [good.records[1], good.records[2]],
            [good.records[0], good.records[2]],
            [good.records[0], other.records[1], other.records[2]],
        )
        for case, records in enumerate(variants):
            with (
                self.subTest(case=case),
                self.assertRaises((FormatError, AuthenticationError)),
            ):
                good.records = records
                self.decode(good.bytes())

    def test_authenticated_noncanonical_inner_headers_are_rejected(self):
        variants = (
            {"magic": b"BAD6"},
            {"kind": 0},
            {"kind": 3},
            {"codec": 1},
            {"reserved": 1},
            {"declared_length": 0xFFFFFFFFFFFFFFFF},
            {"extra_blocks": 1},
        )
        for values in variants:
            malformed = Fixture().append(b"x", **values)
            with (
                self.subTest(values=values),
                self.assertRaises(FormatError),
            ):
                self.decode(malformed.bytes())

    def test_zero_data_and_data_after_short_record_are_rejected(self):
        for fixture in (
            Fixture().append(b"").finish(b""),
            Fixture().append(b"a").append(b"b").finish(b"ab"),
        ):
            with (
                self.subTest(records=len(fixture.records)),
                self.assertRaises(FormatError),
            ):
                self.decode(fixture.bytes())

    def test_authenticated_manifest_size_count_and_digest(self):
        plain = b"authenticated data"
        digest = hashlib.sha256(plain).digest()
        variants = ((len(plain) + 1, 1, digest), (len(plain), 2, digest), (len(plain), 1, bytes(32)))
        for values in variants:
            fixture = Fixture().append(plain).append(struct.pack(">QQ32s", *values), kind=2)
            with self.subTest(values=values), self.assertRaises(AuthenticationError):
                self.decode(fixture.bytes())
        for size in (0, 47, 49):
            fixture = Fixture().append(bytes(size), kind=2)
            with self.subTest(manifest_size=size), self.assertRaises(FormatError):
                self.decode(fixture.bytes())

    def test_trailing_data_and_missing_manifest(self):
        fixture = Fixture().append(b"a")
        with self.assertRaises(FormatError):
            self.decode(fixture.bytes())
        blob = fixture.finish(b"a").bytes()
        for suffix in (b"\x00", blob, fixture.records[-1]):
            with self.assertRaises(FormatError):
                self.decode(blob + suffix)

    def test_partial_read_and_write_streams_preserve_exact_data(self):
        plain = bytes(range(256)) * 17
        encrypted = ShortSink()
        f.encrypt_stream(SmallReader(plain), encrypted, RECOVERY_KEY, chunk_size=4096)
        decoded, source = ShortSink(), SmallReader(encrypted.getvalue(), 11)
        f.decrypt_stream(source, decoded, RECOVERY_KEY.text)
        self.assertEqual(decoded.getvalue(), plain)
        self.assertLessEqual(
            max(source.requests), f.wide.CHUNK_BYTES
        )

    def test_pipe_checks_whole_file_tag_before_inner_transform(self):
        class Pipe(SmallReader):
            def seekable(self):
                return False

            def seek(self, offset, whence=0):
                raise AssertionError("Nonseekable stream rewound")

        plaintext = b"Known fixture for the envelope"
        blob = Fixture().append(plaintext).finish(plaintext).bytes()
        destination = io.BytesIO()
        changed = blob[:-1] + bytes([blob[-1] ^ 1])
        with (
            patch.object(f, "decrypt_inner", side_effect=AssertionError("Inner before full authentication")),
            self.assertRaises(AuthenticationError),
        ):
            f.decrypt_stream(Pipe(changed), destination, PASSWORD)
        self.assertEqual(destination.getvalue(), b"")
        f.decrypt_stream(Pipe(blob), destination, PASSWORD)
        self.assertEqual(destination.getvalue(), plaintext)

    def test_seekable_change_after_whole_file_check_never_releases_plaintext(self):
        class MutableReader(io.BytesIO):
            def seek(self, offset, whence=0):
                if offset == 124 and whence == 0:
                    # Mimic a write to the open file just as the second pass starts.
                    self.getbuffer()[128] ^= 1
                return super().seek(offset, whence)

        source = MutableReader(Fixture().append(b"x").finish(b"x").bytes())
        destination = io.BytesIO()
        with self.assertRaises(AuthenticationError):
            f.decrypt_stream(source, destination, PASSWORD)
        self.assertEqual(destination.getvalue(), b"")

    def test_valid_outer_tag_cannot_bypass_content_binding(self):
        blob = Fixture().append(b"plaintext A").finish(b"plaintext A").bytes(signed_plain=b"plaintext B")
        destination = io.BytesIO()
        with self.assertRaises(AuthenticationError):
            f.decrypt_stream(io.BytesIO(blob), destination, PASSWORD)
        self.assertEqual(destination.getvalue(), b"")

    def test_budget_exact_boundary_and_overflow(self):
        for size in (0, 1, 28, 4095, 4096, 4097):
            plain = bytes(size)
            target = io.BytesIO()
            f.encrypt_stream(io.BytesIO(plain), target, RECOVERY_KEY, chunk_size=4096, max_plaintext_bytes=size)
            decoded = io.BytesIO()
            f.decrypt_stream(io.BytesIO(target.getvalue()), decoded, RECOVERY_KEY.text, max_plaintext_bytes=size)
            self.assertEqual(decoded.getvalue(), plain)
            if size:
                with self.assertRaises(ResourceLimitError):
                    f.decrypt_stream(io.BytesIO(target.getvalue()), io.BytesIO(), RECOVERY_KEY.text,
                                     max_plaintext_bytes=size - 1)

    def test_authentication_failure_produces_no_untrusted_plaintext(self):
        blob = bytearray(Fixture().append(b"private").finish(b"private").bytes())
        blob[128] ^= 1
        destination = io.BytesIO()
        with (
            patch.object(f, "decrypt_inner", side_effect=AssertionError("Unauthenticated inversion")),
            self.assertRaises(AuthenticationError),
        ):
            f.decrypt_stream(io.BytesIO(blob), destination, PASSWORD)
        self.assertEqual(destination.getvalue(), b"")

    def test_nonprogressing_sink_is_rejected(self):
        class StalledSink:
            def write(self, data):
                return 0

        with self.assertRaises(OSError):
            f.encrypt_stream(io.BytesIO(b"x"), StalledSink(), RECOVERY_KEY)

    def test_overreporting_sink_is_rejected(self):
        class OverreportedSink:
            def write(self, data):
                return len(data) + 1

        with self.assertRaises(OSError):
            f._write_all(OverreportedSink(), b"data")

    def test_oversized_reads_are_rejected(self):
        class OversizedReader:
            def read(self, count):
                return bytes(count + 1)

        for reader in (f._read_exact, f._read_chunk):
            with self.subTest(function=reader.__name__), self.assertRaises(OSError):
                reader(OversizedReader(), 3)

    def test_stream_resource_parameters_require_nonnegative_integers(self):
        blob = Fixture().finish(b"").bytes()
        invalid_values = (-1, True, False, None, float("nan"), float("inf"), 1.5, "20", [])
        for direction in (f.encrypt_stream, f.decrypt_stream):
            for parameter in ("max_plaintext_bytes", "total_bytes"):
                for value in invalid_values:
                    with (
                        self.subTest(direction=direction.__name__, parameter=parameter, value=value),
                        patch.object(
                            f, "_derive_keys", side_effect=AssertionError("KDF before budget validation")
                        ),
                        self.assertRaises(ValidationError),
                    ):
                        source = io.BytesIO(b"" if direction is f.encrypt_stream else blob)
                        credential = RECOVERY_KEY if direction is f.encrypt_stream else PASSWORD
                        direction(source, io.BytesIO(), credential, **{parameter: value})

    def test_stream_api_cannot_raise_global_resource_caps(self):
        blob = Fixture().finish(b"").bytes()
        for direction in (f.encrypt_stream, f.decrypt_stream):
            for values in (
                {"max_plaintext_bytes": f.MAX_PLAINTEXT_BYTES + 1},
                {"total_bytes": f.MAX_CONTAINER_BYTES + 1},
            ):
                with (
                    self.subTest(direction=direction.__name__, values=values),
                    patch.object(
                        f, "_derive_keys", side_effect=AssertionError("KDF before budget validation")
                    ),
                    self.assertRaises((ValidationError, ResourceLimitError)),
                ):
                    source = io.BytesIO(b"" if direction is f.encrypt_stream else blob)
                    credential = RECOVERY_KEY if direction is f.encrypt_stream else PASSWORD
                    direction(source, io.BytesIO(), credential, **values)


if __name__ == "__main__":
    unittest.main()
