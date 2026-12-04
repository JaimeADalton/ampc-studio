"""Deterministic properties and bounded grammar tests of the file format.

The six properties request 512 generated examples. Key derivation is checked
independently in parser tests; Feistel, HMAC and AMPC remain real. Fixed test
nonces belong only to the independent authenticated-record fixture.
"""

from __future__ import annotations

import hmac
import io
import struct
import unittest
from unittest.mock import patch

from hypothesis import event, given, settings
from hypothesis import strategies as st
from test_format6_review import PASSWORD, Fixture, review_keys

from ampc_studio import algorithm as a
from ampc_studio import format6 as f
from ampc_studio.errors import AuthenticationError, FormatError, ResourceLimitError

PROPERTY_EXAMPLES = {
    "permutation": 64,
    "matrix": 96,
    "core": 32,
    "headers": 128,
    "authenticated_inner_records": 128,
    "outer_records": 64,
}


def deterministic(examples):
    return settings(max_examples=examples, derandomize=True, database=None, deadline=None)


@st.composite
def core_cases(draw):
    mode = draw(st.sampled_from((1, 2)))
    count = draw(st.integers(min_value=1, max_value=3))
    size = (28 if mode == 1 else 32) * count
    return (
        draw(st.binary(min_size=size, max_size=size)),
        draw(st.binary(min_size=32, max_size=32)),
        draw(st.binary(min_size=16, max_size=16)),
        draw(st.binary(min_size=32, max_size=32)),
        mode,
        draw(st.sampled_from((4, 12, 64))),
    )


@st.composite
def headers(draw):
    raw = bytearray(
        struct.pack(
            ">8sBBBBI16s16s32sI",
            b"AMPCPRO6",
            6,
            draw(st.sampled_from((2, 3))),
            draw(st.sampled_from((1, 2))),
            draw(st.sampled_from((3, 4))),
            draw(st.sampled_from((4096, 16384, 65536, 262144))),
            draw(st.binary(min_size=16, max_size=16)),
            draw(st.binary(min_size=16, max_size=16)),
            draw(st.binary(min_size=32, max_size=32)),
            0,
        )
    )
    for position, value in draw(
        st.lists(
            st.tuples(
                st.integers(min_value=0, max_value=83),
                st.integers(min_value=0, max_value=255),
            ),
            max_size=8,
        )
    ):
        raw[position] = value
    length = draw(st.one_of(st.just(84), st.integers(min_value=0, max_value=84)))
    return bytes(raw[:length])


@st.composite
def inner_records(draw):
    payload = draw(st.binary(max_size=96))
    canonical = draw(st.booleans())
    options = {}
    if not canonical:
        options = {
            "magic": draw(st.one_of(st.just(b"REC6"), st.binary(min_size=4, max_size=4))),
            "kind": draw(st.one_of(st.just(1), st.just(2), st.integers(min_value=0, max_value=255))),
            "codec": draw(st.one_of(st.just(0), st.integers(min_value=0, max_value=255))),
            "reserved": draw(st.one_of(st.just(0), st.integers(min_value=0, max_value=65535))),
            "declared_length": draw(
                st.one_of(
                    st.none(),
                    st.integers(min_value=0, max_value=128),
                    st.integers(min_value=2**63, max_value=2**64 - 1),
                )
            ),
            "extra_blocks": draw(st.integers(min_value=0, max_value=1)),
        }
    return payload, options


class PropertyTests(unittest.TestCase):
    @deterministic(PROPERTY_EXAMPLES["permutation"])
    @given(seed=st.binary(min_size=32, max_size=32))
    def test_every_seed_yields_a_byte_bijection(self, seed):
        keys = a._symbol_round_keys(seed)
        images = [a._permute_symbol(value, keys) for value in range(256)]
        self.assertEqual(set(images), set(range(256)))
        self.assertEqual([a._invert_symbol(value, keys) for value in images], list(range(256)))

    @deterministic(PROPERTY_EXAMPLES["matrix"])
    @given(
        seed=st.binary(min_size=32, max_size=32), determinant=st.integers(min_value=0, max_value=2**256 - 1)
    )
    def test_matrix_coordinate_preserves_the_integer_determinant(self, seed, determinant):
        aa, bb, cc, dd, modulus = a._matrix_coordinate_from_determinant(determinant, seed, 32)
        self.assertEqual(modulus, 2**256)
        self.assertEqual(aa % 2, 1)
        self.assertTrue(all(0 <= value < modulus for value in (aa, bb, cc, dd)))
        # This is the defining determinant invariant, independently of the inverse helper.
        self.assertEqual((aa * dd - bb * cc) % modulus, determinant)
        self.assertEqual(a._recover_determinant_from_coordinate(dd, seed, 32), determinant)

    @deterministic(PROPERTY_EXAMPLES["core"])
    @given(case=core_cases())
    def test_random_keys_domains_and_messages_preserve_inversion(self, case):
        plain, key, nonce, div, mode, rounds = case
        reference = a.encrypt_inner_python(plain, key, nonce, div, mode, rounds)
        selected = a.encrypt_inner(plain, key, nonce, div, mode, rounds)
        self.assertEqual(selected, reference)
        self.assertEqual(a.decrypt_inner(selected, key, nonce, div, mode, rounds), plain)
        self.assertEqual(a.decrypt_inner_python(reference, key, nonce, div, mode, rounds), plain)
        event(f"mode={mode}, rounds={rounds}")

    @deterministic(PROPERTY_EXAMPLES["headers"])
    @given(raw=headers())
    def test_bounded_header_grammar_rejects_before_costly_derivation(self, raw):
        # The oracle is the public wire grammar, not a call to the product parser.
        canonical = False
        if len(raw) == 84:
            magic, version, protection, mode, kdf, chunk, _, _, _, reserved = struct.unpack(
                ">8sBBBBI16s16s32sI", raw
            )
            canonical = (
                magic == b"AMPCPRO6"
                and version == 6
                and (protection, mode, kdf) == (3, 1, 4)
                and chunk in (4096, 16384, 65536, 262144)
                and reserved == 0
            )
        if len(raw) < 84:
            blob = raw
        else:
            keys = review_keys(PASSWORD, raw)
            blob = raw + hmac.digest(keys.header, b"AMPC6/qIND/header" + raw, "sha512")[:32]
        with patch.object(f, "_derive_keys", side_effect=review_keys) as kdf:
            # A canonical authenticated header still lacks the mandatory final record.
            with self.assertRaises(FormatError):
                f.decrypt_stream(io.BytesIO(blob), io.BytesIO(), PASSWORD)
            self.assertEqual(kdf.call_count, int(canonical))
        if canonical:
            self.assertFalse(f.inspect_header(raw)["authenticated"])
        else:
            with self.assertRaises(FormatError):
                f.inspect_header(raw)
        event("canonical header" if canonical else "noncanonical or truncated header")

    @deterministic(PROPERTY_EXAMPLES["authenticated_inner_records"])
    @given(case=inner_records())
    def test_authenticated_inner_grammar_has_bounded_controlled_outcomes(self, case):
        payload, options = case
        fixture = Fixture().append(payload, **options).finish(payload)
        destination = io.BytesIO()
        with patch.object(f, "_derive_keys", side_effect=review_keys):
            try:
                metadata = f.decrypt_stream(
                    io.BytesIO(fixture.bytes()), destination, PASSWORD, max_plaintext_bytes=160
                )
            except (FormatError, AuthenticationError, ResourceLimitError):
                self.assertEqual(destination.getvalue(), b"")
                event("authenticated malformed record rejected")
            else:
                self.assertEqual(destination.getvalue(), payload)
                self.assertEqual(metadata["output_bytes"], len(payload))
                self.assertTrue(metadata["authenticated"])
                event("valid authenticated record accepted")

    @deterministic(PROPERTY_EXAMPLES["outer_records"])
    @given(
        payload=st.binary(min_size=1, max_size=64),
        size=st.one_of(st.none(), st.integers(min_value=0, max_value=2**64 - 1)),
        replacement=st.one_of(st.none(), st.binary(max_size=160)),
    )
    def test_outer_record_fields_never_release_unverified_content(self, payload, size, replacement):
        original = Fixture().append(payload).finish(payload).bytes()
        original_sealed = original[124:-128]
        sealed = original_sealed if replacement is None else replacement + original_sealed[len(replacement):]
        declared = len(original_sealed) if size is None else size
        blob = original[:116] + struct.pack(">Q", declared) + sealed + original[-128:]
        destination = io.BytesIO()
        with patch.object(f, "_derive_keys", side_effect=review_keys):
            try:
                metadata = f.decrypt_stream(io.BytesIO(blob), destination, PASSWORD, max_plaintext_bytes=128)
            except (FormatError, AuthenticationError, ResourceLimitError):
                self.assertEqual(destination.getvalue(), b"")
                event("outer record rejected")
            else:
                self.assertEqual(destination.getvalue(), payload)
                self.assertTrue(metadata["authenticated"])
                event("unchanged outer record accepted")


if __name__ == "__main__":
    unittest.main()
