"""A test's teardowns run within the cleanup budget, after a body timeout too."""

import time

from fidelity_tests_runner.behavioral import run as run_module
from fidelity_tests_runner.behavioral.context import FIXED_CREDS, Context
from fidelity_tests_runner.behavioral.harness import VERDICT_PASSED


def test_a_teardown_after_a_body_timeout_sees_the_cleanup_budget():
    seen: dict[str, float | None] = {}

    def check(ctx):
        ctx.on_cleanup(lambda: seen.__setitem__("teardown", ctx.time_left()))
        time.sleep(1.0)
        seen["body"] = ctx.time_left()

    result = run_module.run_check(
        lambda: Context("http://127.0.0.1:9", creds=FIXED_CREDS),
        "c",
        "g",
        check,
        timeout_s=0.2,
        cleanup_timeout_s=40,
    )
    assert result.timed_out
    assert seen["teardown"] is not None and seen["teardown"] > 30
    time.sleep(1.2)
    assert seen["body"] == 0.0


def test_a_context_whose_start_deadline_takes_no_this_thread_still_runs():
    """A caller's own context with ``start_deadline(budget_s)`` keeps one budget, no TypeError."""

    class OwnContext(Context):
        def start_deadline(self, budget_s):  # the older signature
            super().start_deadline(budget_s)

    torn_down = []

    def check(ctx):
        ctx.on_cleanup(lambda: torn_down.append(ctx.time_left()))

    result = run_module.run_check(
        lambda: OwnContext("http://127.0.0.1:9", creds=FIXED_CREDS), "c", "g", check, timeout_s=5
    )
    assert result.verdict == VERDICT_PASSED and not result.runner_fault
    assert torn_down and torn_down[0] is not None
