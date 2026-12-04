"""Unit tests and C/Python parity checks for the AMPC core."""

from __future__ import annotations

import random
import unittest
from array import array
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

try:
    from ampc_studio import algorithm as a
except ImportError:
    a = None


class AlgorithmTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(a, "The algorithm module must exist")
        self.key = bytes(range(32))
        self.nonce = bytes(range(16))
        self.diversifier = bytes(range(32, 64))

    def test_every_symbol_is_permuted_bijectively(self):
        for seed_index in range(16):
            keys = a._symbol_round_keys(bytes([seed_index]) * 32)
            encrypted = [a._permute_symbol(i, keys) for i in range(256)]
            self.assertEqual(len(set(encrypted)), 256)
            self.assertEqual(
                [a._invert_symbol(i, keys) for i in encrypted], list(range(256))
            )

    def test_matrix_inverse_at_integer_boundaries(self):
        for value in (0, 1, 255, 511**28 - 1, 2**256 - 1):
            aa, bb, cc, dd, modulus = a._matrix_coordinate_from_determinant(
                value, self.key, 32
            )
            self.assertEqual(aa & 1, 1)
            self.assertEqual((aa * dd - bb * cc) % modulus, value)
            self.assertEqual(
                a._recover_determinant_from_coordinate(dd, self.key, 32), value
            )

    def test_roundtrip_modes_rounds_and_batch_boundary(self):
        rng = random.Random(20261125)
        for mode in (1, 2):
            block = 28 if mode == 1 else 32
            for rounds in (4, 12, 64):
                for blocks in (1, 2, 7, 65):
                    plain = rng.randbytes(block * blocks)
                    with self.subTest(mode=mode, rounds=rounds, blocks=blocks):
                        cipher = a.encrypt_inner(
                            plain, self.key, self.nonce, self.diversifier, mode, rounds
                        )
                        self.assertEqual(len(cipher), 32 * blocks)
                        self.assertEqual(
                            a.decrypt_inner(
                                cipher,
                                self.key,
                                self.nonce,
                                self.diversifier,
                                mode,
                                rounds,
                            ),
                            plain,
                        )

    def test_explanation_matches_transformation(self):
        for mode in (1, 2):
            plain = bytes(range(28 if mode == 1 else 32))
            result = a.explain_block(
                plain, self.key, self.nonce, self.diversifier, mode
            )
            self.assertEqual(result["determinant"], result["recovered_determinant"])
            self.assertEqual(
                bytes.fromhex(result["stored_coordinate_hex"]),
                a.encrypt_inner(plain, self.key, self.nonce, self.diversifier, mode),
            )
        with self.assertRaises(a.ValidationError):
            a.explain_block(bytes(56), self.key, self.nonce, self.diversifier)

    def test_input_validation_and_cancellation(self):
        for mode in (True, 0, 3, "1"):
            with self.assertRaises(a.ValidationError):
                a.encrypt_inner(bytes(28), self.key, self.nonce, self.diversifier, mode)
        for rounds in (True, 3, 65, 12.0):
            with self.assertRaises(a.ValidationError):
                a.encrypt_inner(
                    bytes(28), self.key, self.nonce, self.diversifier, rounds=rounds
                )
        for key in (b"", bytes(31), bytes(33)):
            with self.assertRaises(a.ValidationError):
                a.encrypt_inner(bytes(28), key, self.nonce, self.diversifier)
        with self.assertRaises(a.FormatError):
            a.encrypt_inner(bytes(27), self.key, self.nonce, self.diversifier)
        with self.assertRaises(a.FormatError):
            a.decrypt_inner(b"", self.key, self.nonce, self.diversifier)
        self.assertEqual(
            a.encrypt_inner(b"", self.key, self.nonce, self.diversifier), b""
        )

        def stop():
            raise RuntimeError("cancelled test")

        with self.assertRaisesRegex(RuntimeError, "cancelled test"):
            a.encrypt_inner(
                bytes(28), self.key, self.nonce, self.diversifier, cancel_check=stop
            )

    def test_python_native_differential(self):
        rng = random.Random(843721)
        for mode in (1, 2):
            size = 28 if mode == 1 else 32
            for rounds in (4, 12, 64):
                for count in (1, 3, 65):
                    with self.subTest(mode=mode, rounds=rounds, count=count):
                        key, nonce, div = (
                            rng.randbytes(32),
                            rng.randbytes(16),
                            rng.randbytes(32),
                        )
                        plain = rng.randbytes(size * count)
                        expected = a.encrypt_inner_python(
                            plain, key, nonce, div, mode, rounds
                        )
                        actual = a.encrypt_inner(plain, key, nonce, div, mode, rounds)
                        self.assertEqual(actual, expected)
                        self.assertEqual(
                            a.decrypt_inner(actual, key, nonce, div, mode, rounds),
                            plain,
                        )
                        self.assertEqual(
                            a.decrypt_inner_python(
                                actual, key, nonce, div, mode, rounds
                            ),
                            plain,
                        )

    def test_memoryviews_use_actual_byte_counts(self):
        plain = memoryview(array("I", range(7)))
        ciphertext = a.encrypt_inner(plain, self.key, self.nonce, self.diversifier)
        self.assertEqual(
            a.decrypt_inner(ciphertext, self.key, self.nonce, self.diversifier),
            plain.tobytes(),
        )
        with self.assertRaises(a.ValidationError):
            a.encrypt_inner(
                bytes(28),
                memoryview(array("I", range(32))),
                self.nonce,
                self.diversifier,
            )
        released = memoryview(bytes(28))
        released.release()
        with self.assertRaises(a.ValidationError):
            a.encrypt_inner(released, self.key, self.nonce, self.diversifier)

    def test_owned_copies_revalidated_before_native(self):
        class DeceptiveBytes(bytes):
            def __len__(self):
                return 32

        with self.assertRaises(a.ValidationError):
            a.encrypt_inner(
                bytes(28), DeceptiveBytes(bytes(33)), self.nonce, self.diversifier
            )

    def test_fallback_matches_reference(self):
        plain = bytes(range(28))
        expected = a.encrypt_inner_python(plain, self.key, self.nonce, self.diversifier)
        with patch.object(a, "_native", None):
            self.assertEqual(a.backend_info()["backend"], "python")
            self.assertEqual(
                a.encrypt_inner(plain, self.key, self.nonce, self.diversifier), expected
            )
            self.assertEqual(
                a.decrypt_inner(expected, self.key, self.nonce, self.diversifier), plain
            )

    def test_parallel_independent_calls_and_cancellation(self):
        data = bytes(range(28)) * 67

        def roundtrip(_):
            cipher = a.encrypt_inner(data, self.key, self.nonce, self.diversifier)
            return a.decrypt_inner(cipher, self.key, self.nonce, self.diversifier)

        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(list(pool.map(roundtrip, range(8))), [data] * 8)
        ciphertext = a.encrypt_inner(data, self.key, self.nonce, self.diversifier)
        for inverse in (False, True):
            calls = [0]

            def stop(calls=calls):
                calls[0] += 1
                if calls[0] > 1:
                    raise RuntimeError("cancelled test")

            with self.assertRaisesRegex(RuntimeError, "cancelled test"):
                function = a.decrypt_inner if inverse else a.encrypt_inner
                function(
                    ciphertext if inverse else data,
                    self.key,
                    self.nonce,
                    self.diversifier,
                    cancel_check=stop,
                )


if __name__ == "__main__":
    unittest.main()
