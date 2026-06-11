"""Regression tests for RSA-OAEP chat project."""
import unittest
from oaep import HASH_LEN, oaep_pad, oaep_unpad, mgf1, sha256
from rsa_core import gen_keys, encrypt, decrypt


class TestOAEP(unittest.TestCase):
    def test_pad_unpad_roundtrip(self):
        for size in (128, 256):
            for msg in (b"", b"a", b"hello world", b"\x00\x01\x02\x03"):
                padded = oaep_pad(msg, size)
                self.assertEqual(len(padded), size)
                self.assertEqual(padded[0], 0)
                unpadded = oaep_unpad(padded, size)
                self.assertEqual(unpadded, msg)

    def test_wrong_key_size_raises(self):
        msg = b"hi"
        padded = oaep_pad(msg, 256)
        with self.assertRaises(ValueError):
            oaep_unpad(padded, 128)

    def test_tampered_ciphertext_raises(self):
        padded = oaep_pad(b"test", 128)
        corrupted = bytearray(padded)
        corrupted[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            oaep_unpad(bytes(corrupted), 128)

    def test_different_label_raises(self):
        padded = oaep_pad(b"test", 128, label=b"label_a")
        with self.assertRaises(ValueError):
            oaep_unpad(padded, 128, label=b"label_b")

    def test_mgf1_deterministic(self):
        seed = b"\xaa" * 32
        self.assertEqual(mgf1(seed, 16), mgf1(seed, 16))

    def test_mgf1_length(self):
        seed = b"\xbb" * 32
        self.assertEqual(len(mgf1(seed, 0)), 0)
        self.assertEqual(len(mgf1(seed, 10)), 10)
        self.assertEqual(len(mgf1(seed, 64)), 64)

    def test_sha256_output(self):
        self.assertEqual(len(sha256(b"")), 32)
        self.assertEqual(len(sha256(b"x" * 1000)), 32)


class TestRSA(unittest.TestCase):
    def test_1024_keygen_returns_pub_priv(self):
        pub, priv = gen_keys(1024)
        n, e = pub
        n2, d = priv
        self.assertEqual(n, n2)
        self.assertEqual(e, 65537)
        self.assertIsNotNone(d)
        self.assertNotEqual(d, e)

    def test_encrypt_decrypt_short_message(self):
        pub, priv = gen_keys(1024)
        for msg in (b"", b"a", b"hello world"):
            ct = encrypt(pub, msg)
            pt = decrypt(priv, ct)
            self.assertEqual(pt, msg)

    def test_encrypt_decrypt_long_message_chunked(self):
        pub, priv = gen_keys(1024)
        for length in (54, 100, 200, 500):
            msg = b"A" * length
            ct = encrypt(pub, msg)
            pt = decrypt(priv, ct)
            self.assertEqual(pt, msg)

    def test_chunk_count(self):
        pub, priv = gen_keys(1024)
        k = 128
        msg = b"B" * 100
        ct = encrypt(pub, msg)
        self.assertEqual(len(ct) // k, 2)

    def test_wrong_key_fails(self):
        pub_a, priv_a = gen_keys(1024)
        pub_b, priv_b = gen_keys(1024)
        ct = encrypt(pub_a, b"secret")
        with self.assertRaises((ValueError, OverflowError)):
            decrypt(priv_b, ct)

    def test_encrypt_not_deterministic(self):
        pub, _ = gen_keys(1024)
        ct1 = encrypt(pub, b"msg")
        ct2 = encrypt(pub, b"msg")
        self.assertNotEqual(ct1, ct2)


if __name__ == "__main__":
    unittest.main()
