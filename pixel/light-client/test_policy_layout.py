import unittest

from policy_layout import decode, slots


class LayoutTest(unittest.TestCase):
    def test_mapping_slot_is_key_and_slot_zero(self):
        self.assertEqual(slots(bytes(32))["allowed_app_hash"], int(
            "ad3228b676f7d3cd4284a5443f17f1962b36e491b30a40b2405849e597ba5fb5", 16))
        self.assertNotEqual(slots(bytes.fromhex("01" + "00" * 31))["allowed_app_hash"],
                            slots(bytes(32))["allowed_app_hash"])

    def test_packed_epoch_is_low_eight_bytes(self):
        packed = bytes.fromhex("00000000" + "11" * 20 + "000000000000002a")
        value = decode(bytes(31) + b"\x01", bytes.fromhex("ab" * 32), packed)
        self.assertEqual(value["epoch"], 42)
        self.assertTrue(value["allowed"])
        self.assertEqual(value["module_id"], "ab" * 32)

    def test_bad_bool_rejected(self):
        with self.assertRaises(ValueError):
            decode(bytes(31) + b"\x02", bytes(32), bytes(32))


if __name__ == "__main__":
    unittest.main()
