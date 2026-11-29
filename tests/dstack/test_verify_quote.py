import copy
import hashlib
import unittest

from tools.verify_dstack_quote import QuoteCheckError, verify_measurements, verified_device_id


APP = bytes.fromhex("11" * 20)
OS = bytes.fromhex("33" * 32)
COMPOSE_HASH = bytes.fromhex("55" * 32)


def evidence():
    compose_hash = COMPOSE_HASH
    events = []
    for index in range(3):
        events.append({"imr": index, "digest": hashlib.sha384(bytes([index])).hexdigest(),
                       "event_type": 1, "event": "firmware", "event_payload": ""})
    for name, payload in (("app-id", APP), ("compose-hash", compose_hash),
                          ("os-image-hash", OS)):
        kind = 134217729
        digest = hashlib.sha384(kind.to_bytes(4, "little") + b":" + name.encode() +
                                b":" + payload).hexdigest()
        events.append({"imr": 3, "digest": digest, "event_type": kind,
                       "event": name, "event_payload": payload.hex()})
    rtmrs = {}
    for index in range(4):
        state = b"\x00" * 48
        for event in events:
            if event["imr"] == index:
                state = hashlib.sha384(state + bytes.fromhex(event["digest"])).digest()
        rtmrs[f"rt_mr{index}"] = state.hex()
    td = {"mr_td": "aa" * 48,
          "mr_config_id": (b"\x01" + compose_hash + b"\x00" * 15).hex(),
          "td_attributes": "00" * 8, **rtmrs}
    capture = {"tcb_info": {"event_log": events}}
    expected = {"app_id": "0x" + APP.hex(), "compose_hash": "0x" + compose_hash.hex(),
                "os_image_hash": "0x" + OS.hex(),
                "expected_boot_mrs": {"mrtd": td["mr_td"],
                                      **{f"rtmr{i}": td[f"rt_mr{i}"] for i in range(3)}}}
    return capture, td, expected


class QuoteMeasurementTests(unittest.TestCase):
    def test_verified_ppid_binds_independent_device_pin(self):
        class Verified:
            ppid = bytes(range(16))

        expected = "0x" + hashlib.sha256(Verified.ppid).hexdigest()
        self.assertEqual(verified_device_id(Verified(), expected), expected)
        with self.assertRaisesRegex(QuoteCheckError, "differs from independent pin"):
            verified_device_id(Verified(), "0x" + "00" * 32)
        Verified.ppid = b""
        with self.assertRaisesRegex(QuoteCheckError, "wrong size"):
            verified_device_id(Verified())

    def test_exact_quote_bound_inputs_pass(self):
        capture, td, expected = evidence()
        result = verify_measurements(capture, td, **expected)
        self.assertEqual(result["event_counts"], {"0": 1, "1": 1, "2": 1, "3": 3})

    def test_tampered_event_payload_cannot_keep_quote_measurement(self):
        capture, td, expected = evidence()
        capture["tcb_info"]["event_log"][-1]["event_payload"] = "44" * 32
        with self.assertRaisesRegex(QuoteCheckError, "event digest differs"):
            verify_measurements(capture, td, **expected)

    def test_rehashed_false_event_cannot_keep_quote_measurement(self):
        capture, td, expected = evidence()
        event = capture["tcb_info"]["event_log"][-1]
        event["event_payload"] = "44" * 32
        event["digest"] = hashlib.sha384(event["event_type"].to_bytes(4, "little") +
                                          b":" + event["event"].encode() + b":" +
                                          bytes.fromhex(event["event_payload"])).hexdigest()
        with self.assertRaisesRegex(QuoteCheckError, "RTMR3 replay differs"):
            verify_measurements(capture, td, **expected)

    def test_expected_compose_hash_must_be_in_mrconfigid(self):
        capture, td, expected = evidence()
        with self.assertRaisesRegex(QuoteCheckError, "MRCONFIGID differs"):
            verify_measurements(capture, td, **dict(expected, compose_hash="0x" + "56" * 32))

    def test_wrong_expected_policy_and_debug_mode_rejected(self):
        capture, td, expected = evidence()
        with self.assertRaisesRegex(QuoteCheckError, "quote-bound app"):
            verify_measurements(capture, td, **dict(expected, app_id="0x" + "22" * 20))
        debug = copy.deepcopy(td)
        debug["td_attributes"] = "01" + "00" * 7
        with self.assertRaisesRegex(QuoteCheckError, "debug mode"):
            verify_measurements(capture, debug, **expected)

    def test_each_independent_boot_measurement_is_required(self):
        capture, td, expected = evidence()
        for name in ("mrtd", "rtmr0", "rtmr1", "rtmr2"):
            changed = copy.deepcopy(expected)
            changed["expected_boot_mrs"][name] = "ff" * 48
            with self.subTest(name=name), self.assertRaisesRegex(
                    QuoteCheckError, f"approved OS boot {name} differs"):
                verify_measurements(capture, td, **changed)


if __name__ == "__main__":
    unittest.main()
