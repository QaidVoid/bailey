"""Exercise credential checks without starting Bailey or inspecting the host."""

import math
from pathlib import Path
import runpy
import unittest


probe = runpy.run_path(str(Path(__file__).with_name("credential_probe.py")))
inspect_broker = probe["inspect_broker"]
check_bindings = probe["check_bindings"]
finish = probe["finish"]


class BrokerInspection(unittest.TestCase):
    """A successful read belongs to the same child throughout inspection."""

    def test_interleaved_runs(self):
        rows = [
            (8, 1, "bailey-broker", 11),
            (9, 40, "bailey", 12),
            (41, 40, "bailey-broker", 13),
            (51, 50, "bailey-broker", 14),
        ]
        first = (b"CA_BUNDLE=private-a/ca.pem", b"41 bailey-broker")
        second = (b"CA_BUNDLE=private-b/ca.pem", b"51 bailey-broker")
        reads = []

        def read_second(pid):
            self.assertEqual(pid, 51)
            reads.append(pid)
            return second

        def read_first(pid):
            self.assertEqual(pid, 41)
            reads.append(pid)
            self.assertEqual(inspect_broker(50, lambda: rows.copy(), read_second), second)
            return first

        self.assertEqual(inspect_broker(40, lambda: rows.copy(), read_first), first)
        self.assertEqual(reads, [41, 51])

    def test_absent_or_ambiguous_child_is_not_read(self):
        stale = (8, 1, "bailey-broker", 11)
        first = (41, 40, "bailey-broker", 13)
        second = (42, 40, "bailey-broker", 14)
        for rows in ([stale], [stale, first, second]):
            with self.subTest(rows=rows), self.assertRaises(RuntimeError):
                inspect_broker(40, lambda: rows.copy(), self.fail)

    def test_lost_or_replaced_child(self):
        for after in ([], [(41, 40, "bailey-broker", 99)], [(42, 40, "bailey-broker", 14)]):
            rows = [(41, 40, "bailey-broker", 13)]

            def read(pid):
                self.assertEqual(pid, 41)
                rows[:] = after
                return b"clean", b"clean"

            with self.subTest(after=after), self.assertRaises(RuntimeError):
                inspect_broker(40, lambda: rows.copy(), read)

    def test_inaccessible_fields_remain_unknown(self):
        for pair in ((b"clean", None), (None, b"clean")):
            with self.subTest(pair=pair):
                result = inspect_broker(
                    40, lambda: [(41, 40, "bailey-broker", 13)], lambda pid: pair
                )
                self.assertEqual(result, pair)


class CredentialBindings(unittest.TestCase):
    """Upstreams and absence checks distinguish the two input sources."""

    def setUp(self):
        self.env = "env-a713"
        self.fd = "fd-b829"
        self.records = {
            "cred.test": {
                "path": "/ok",
                "authorization": "Bearer " + self.env,
                "x-api-key": None,
            },
            "cred2.test": {
                "path": "/ok",
                "authorization": None,
                "x-api-key": self.fd,
            },
        }
        self.clean = (b"target", b"hook", b"broker", b"listing")

    def check(self, observations):
        return check_bindings(self.records, observations, self.env, self.fd)

    def test_clean_observations(self):
        self.assertIs(self.check(self.clean), True)

    def test_swapped_values(self):
        self.records["cred.test"]["authorization"] = "Bearer " + self.fd
        self.records["cred2.test"]["x-api-key"] = self.env
        with self.assertRaises(AssertionError):
            self.check(self.clean)

    def test_wrong_headers_or_path(self):
        for host, key, wrong in (
            ("cred.test", "x-api-key", self.fd),
            ("cred2.test", "authorization", "Bearer " + self.env),
            ("cred.test", "authorization", self.env),
            ("cred2.test", "x-api-key", None),
            ("cred.test", "path", "/other"),
            ("cred2.test", "path", "/other"),
        ):
            with self.subTest(host=host, key=key):
                record = {**self.records[host], key: wrong}
                records = {**self.records, host: record}
                with self.assertRaises(AssertionError):
                    check_bindings(records, self.clean, self.env, self.fd)

    def test_unavailable_observations(self):
        for i in range(4):
            with self.subTest(i=i):
                observed = list(self.clean)
                observed[i] = None
                self.assertIsNone(self.check(tuple(observed)))

    def test_leaks_even_with_incomplete_evidence(self):
        for i in range(4):
            for value in (self.env, self.fd):
                with self.subTest(i=i, value=value):
                    observed = list(self.clean)
                    observed[i] = b"prefix=" + value.encode() + b"\x00suffix"
                    with self.assertRaises(AssertionError):
                        self.check(tuple(observed))
                    observed[(i - 1) % 4] = None
                    with self.assertRaises(AssertionError):
                        self.check(tuple(observed))


class TargetLifetime(unittest.TestCase):
    """The target can leave only after reporting and confirmed inspection."""

    def test_completion_before_or_after_report(self):
        for completed_early in (True, False):
            with self.subTest(completed_early=completed_early):
                events = ["complete"] if completed_early else []

                def wait(timeout):
                    self.assertTrue(math.isfinite(timeout) and timeout > 0)
                    self.assertIn("report", events)
                    if not completed_early:
                        events.append("complete")
                    events.append("wait")
                    return True

                finish(lambda: events.append("report"), wait)
                self.assertEqual(events.count("report"), 1)
                self.assertIn("wait", events)

    def test_abandoned_inspection(self):
        events = []

        def wait(timeout):
            self.assertTrue(math.isfinite(timeout) and timeout > 0)
            self.assertEqual(events, ["report"])
            events.append("wait")
            return False

        with self.assertRaises(TimeoutError):
            finish(lambda: events.append("report"), wait)
        self.assertEqual(events, ["report", "wait"])


if __name__ == "__main__":
    unittest.main()
