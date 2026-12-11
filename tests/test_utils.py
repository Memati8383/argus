"""ARGUS test suite (offline, no network)."""
from __future__ import annotations

import unittest

from arguskit.modules import utils


class TestUtils(unittest.TestCase):
    def test_b64_roundtrip(self) -> None:
        self.assertEqual(utils.b64d(utils.b64e("hello")), "hello")
        self.assertEqual(utils.b64d("aGVs\nbG8="), "hello")

    def test_b64_invalid_reports_error(self) -> None:
        self.assertIn("hata", utils.run("b64d", "!!!!"))
        self.assertIn("hata", utils.run("b64d", "a"))

    def test_hex_roundtrip(self) -> None:
        self.assertEqual(utils.hexd(utils.hexe("abc")), "abc")

    def test_hex_invalid_reports_error(self) -> None:
        self.assertIn("hata", utils.run("hexd", "zz"))
        self.assertIn("hata", utils.run("hexd", "abc"))

    def test_rot13(self) -> None:
        self.assertEqual(utils.rot13("hello"), "uryyb")

    def test_morse_roundtrip(self) -> None:
        enc = utils.morse("sos")
        self.assertEqual(utils.morse(enc, "dec"), "sos")

    def test_hashid_md5(self) -> None:
        self.assertIn("MD5", utils.hashid("d41d8cd98f00b204e9800998ecf8427e"))

    def test_hashid_unknown(self) -> None:
        self.assertIn("bilinmeyen", utils.hashid("xyz"))

    def test_jwt_decode(self) -> None:
        token = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjMifQ."
        out = utils.jwt_decode(token)
        self.assertIn("alg", out)
        self.assertIn("sub", out)

    def test_iocs(self) -> None:
        text = "contact a@b.com or visit https://x.io from 1.2.3.4"
        out = utils.iocs(text)
        self.assertIn("a@b.com", out)
        self.assertIn("1.2.3.4", out)

    def test_cidr(self) -> None:
        out = utils.cidr("10.0.0.0/24")
        self.assertIn("10.0.0.0", out)
        self.assertIn("254", out)

    def test_pw_strength(self) -> None:
        self.assertIn("bit", utils.pw_strength("abc"))

    def test_epoch_unix(self) -> None:
        out = utils.epoch("1700000000")
        self.assertIn("utc=2023-11-14 22:13:20", out)

    def test_epoch_invalid(self) -> None:
        self.assertIn("taninmadi", utils.epoch("not-a-date"))

    def test_run_unknown_op(self) -> None:
        self.assertIn("bilinmeyen", utils.run("nope", "x"))

    def test_run_chain(self) -> None:
        self.assertEqual(utils.chain("hello", "b64e|b64d"), "hello")
