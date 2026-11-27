import os
import tempfile
import unittest

from agentproof.reliability import (Checkpoint, CircuitBreaker, CircuitOpenError, IdempotencyStore, RetryExhausted,
                                    RetryPolicy, retry_call)


class RetryTests(unittest.TestCase):
    def test_succeeds_after_transient_failures(self):
        calls, slept = [], []

        def flaky():
            calls.append(1)
            if len(calls) < 3:
                raise TimeoutError("slow")
            return "ok"
        self.assertEqual(retry_call(flaky, RetryPolicy(max_attempts=3, base_delay=1), sleep=slept.append), "ok")
        self.assertEqual(slept, [1, 2])

    def test_exhaustion_raises(self):
        def always():
            raise ConnectionError("down")
        with self.assertRaises(RetryExhausted) as ctx:
            retry_call(always, RetryPolicy(max_attempts=2))
        self.assertEqual(ctx.exception.attempts, 2)

    def test_non_retryable_propagates_immediately(self):
        calls = []

        def bug():
            calls.append(1)
            raise ValueError("bug")
        with self.assertRaises(ValueError):
            retry_call(bug, RetryPolicy(max_attempts=5))
        self.assertEqual(len(calls), 1)

    def test_backoff_capped(self):
        self.assertEqual(RetryPolicy(max_attempts=5, base_delay=1, factor=10, max_delay=50).delays(), [1, 10, 50, 50])
        with self.assertRaises(ValueError):
            RetryPolicy(max_attempts=0)


class IdempotencyTests(unittest.TestCase):
    def test_runs_once_per_key(self):
        store, calls = IdempotencyStore(), []
        for _ in range(3):
            store.run_once("k", {"a": 1}, lambda: calls.append(1) or len(calls))
        self.assertEqual(len(calls), 1)

    def test_key_reuse_with_different_request_rejected(self):
        store = IdempotencyStore()
        store.run_once("k", {"a": 1}, lambda: 1)
        with self.assertRaises(ValueError):
            store.run_once("k", {"a": 2}, lambda: 2)

    def test_persists_across_instances(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "idem.json")
            IdempotencyStore(path).run_once("k", 1, lambda: "first")
            self.assertEqual(IdempotencyStore(path).run_once("k", 1, lambda: "second"), "first")


class BreakerTests(unittest.TestCase):
    def test_opens_then_half_opens(self):
        now = [0.0]
        cb = CircuitBreaker(failure_threshold=2, reset_after=10, clock=lambda: now[0])

        def fail():
            raise RuntimeError("x")
        for _ in range(2):
            with self.assertRaises(RuntimeError):
                cb.call(fail)
        self.assertEqual(cb.state, "open")
        with self.assertRaises(CircuitOpenError):
            cb.call(lambda: 1)
        now[0] = 11
        self.assertEqual(cb.call(lambda: 1), 1)
        self.assertEqual(cb.state, "closed")


class CheckpointTests(unittest.TestCase):
    def test_mark_and_reload(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cp.json")
            Checkpoint(path).mark("step1", {"n": 1})
            cp = Checkpoint(path)
            self.assertTrue(cp.done("step1"))
            self.assertEqual(cp.get("step1"), {"n": 1})
            self.assertFalse(cp.done("step2"))


if __name__ == "__main__":
    unittest.main()
