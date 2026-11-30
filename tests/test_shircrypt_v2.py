"""Unit tests for shircrypt v2 additions (seal_wire_message, open_wire_message, Ctr256Stream, TLBinaryReader/Writer)."""

from __future__ import annotations

import unittest

from shircrypt import Ctr256Stream, NativeAuthKey, TLBinaryReader, TLBinaryWriter


class ShircryptV2Tests(unittest.TestCase):
    def test_wire_message_roundtrip(self) -> None:
        ak = NativeAuthKey(b"\x33" * 256)
        pkt = ak.seal_wire_message(123456789, 987654321, 777777, 3, b"HELLO_WIRE", from_client=True)
        salt, sid, mid, seq, body = ak.open_wire_message(pkt, from_client=True)
        self.assertEqual((salt, sid, mid, seq, body), (123456789, 987654321, 777777, 3, b"HELLO_WIRE"))

    def test_ctr256_stream_roundtrip(self) -> None:
        key = b"\x44" * 32
        iv = b"\x55" * 16
        enc = Ctr256Stream(key, iv)
        dec = Ctr256Stream(key, iv)
        c1 = enc.update(b"first-")
        c2 = enc.update(b"second-chunk")
        self.assertEqual(dec.update(c1) + dec.update(c2), b"first-second-chunk")

    def test_tl_binary_writer_and_reader(self) -> None:
        w = TLBinaryWriter()
        w.write_int(-42)
        w.write_uint(0xDEADBEEF)
        w.write_long(2**50)
        w.write_double(3.5)
        w.write_bool(True)
        w.write_bool(False)
        w.write_bytes(b"abcde")
        w.write_string("سلام شیردال")
        w.write_bytes(b"X" * 300)  # extended length >= 254

        r = TLBinaryReader(w.to_bytes())
        self.assertEqual(r.read_int(), -42)
        self.assertEqual(r.read_uint(), 0xDEADBEEF)
        self.assertEqual(r.read_long(), 2**50)
        self.assertEqual(r.read_double(), 3.5)
        self.assertTrue(r.read_bool())
        self.assertFalse(r.read_bool())
        self.assertEqual(r.read_bytes(), b"abcde")
        self.assertEqual(r.read_string(), "سلام شیردال")
        self.assertEqual(r.read_bytes(), b"X" * 300)
        self.assertEqual(r.remaining, 0)

    def test_wire_message_rejects_huge_msg_len(self) -> None:
        import struct
        ak = NativeAuthKey(b"\x33" * 256)
        bad_inner = struct.pack("<qQqII", 1, 2, 3, 4, 0xFFFFFFFF) + b"ABCD"
        pkt = ak.seal_packet(bad_inner, from_client=True)
        with self.assertRaises(ValueError):
            ak.open_wire_message(pkt, from_client=True)

    def test_factorize_pq_rejects_prime(self) -> None:
        import shircrypt
        with self.assertRaises(ValueError):
            shircrypt.factorize_pq(17)
        with self.assertRaises(ValueError):
            shircrypt.factorize_pq(1000000007)

    def test_tl_writer_rejects_over_16mib(self) -> None:
        w = TLBinaryWriter()
        with self.assertRaises(ValueError):
            w.write_bytes(b"\x00" * (1 << 24))


if __name__ == "__main__":
    unittest.main()
