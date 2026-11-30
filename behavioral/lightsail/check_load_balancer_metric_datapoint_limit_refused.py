"""load-balancer-metric-datapoint-limit-refused."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "load-balancer-metric-datapoint-limit-refused"
GROUP = "metrics"
SERVICES = ["lightsail"]
_ACTIVE_BUDGET_S = 600.0
_DATAPOINT_LIMIT = 1440


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _expect_refusal(got: tuple[str, str], code: str, prefix: str, suffix: str, what: str) -> None:
    """Assert the code exactly and the message as fixed text around the resource name."""
    err_code, message = got
    assert err_code == code and message.startswith(prefix) and message.endswith(suffix), (
        f"{what} gave {got!r}, expected {code} with {prefix!r}<name>{suffix!r}"
    )


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _await_active(ls, name: str, budget_s: float, cap_s: float) -> None:
    deadline = time.monotonic() + budget_s
    state = None
    while time.monotonic() < deadline:
        state = ls.get_load_balancer(loadBalancerName=name)["loadBalancer"]["state"]
        if state == "active":
            return
        time.sleep(2)
    if budget_s < cap_s and state != "failed":
        raise TimeoutError(
            f"load balancer never became active; last state {state!r}: "
            "the run budget ended first; not graded"
        )
    raise AssertionError(f"load balancer never became active; last state {state!r}")


def _delete_balancer(ls, name: str) -> None:
    """Delete the load balancer and wait until a read no longer finds it."""
    ls.delete_load_balancer(loadBalancerName=name)
    for _ in range(90):
        try:
            ls.get_load_balancer(loadBalancerName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"load balancer {name} still readable after its delete")


@tags("axis:rejection", "cap:c2", "cap:c5", "concern:metrics", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A load balancer's metric query may span at most 1,440 periods and needs a period that is a
    multiple of 60; a query at those bounds answers no data for a window before the balancer existed.
    """
    ls = ctx.client("lightsail")
    name = ctx.unique_name("sim2real-behav-lb-")
    created = datetime.datetime.now(datetime.timezone.utc)
    ls.create_load_balancer(loadBalancerName=name, instancePort=80,
                            tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _delete_balancer(ls, name), "NotFoundException"))
    _await_active(ls, name, budget_s=_budget_s(ctx, _ACTIVE_BUDGET_S, 120), cap_s=_ACTIVE_BUDGET_S)

    end = created - datetime.timedelta(hours=1)

    def query(period: int, periods: int):
        return ls.get_load_balancer_metric_data(
            loadBalancerName=name, metricName="RequestCount", period=period,
            startTime=end - datetime.timedelta(seconds=period * periods), endTime=end,
            unit="Count", statistics=["Sum"],
        )

    at_limit = query(60, _DATAPOINT_LIMIT)
    assert (at_limit["metricName"], at_limit["metricData"]) == ("RequestCount", []), (
        f"a full day of minutes before the balancer existed returned {at_limit!r}"
    )
    got = _refusal(lambda: query(60, _DATAPOINT_LIMIT + 1))
    assert got == ("InvalidInputException", (
        "There were 1 issues found with your request. Your requested number of datapoints exceeds "
        "the limit of 1,440. Please reduce the datapoints requested by increasing Period, or "
        "decreasing the time range.."
    )), f"1,441 one-minute periods gave {got!r}"
    wider = query(120, _DATAPOINT_LIMIT)
    assert wider["metricData"] == [], f"1,440 two-minute periods returned {wider!r}"

    got = _refusal(lambda: query(90, 10))
    assert got == ("InvalidInputException", (
        "There were 1 issues found with your request. Period must be greater than 0 and a "
        "multiple of 60."
    )), f"a 90 second period gave {got!r}"

    _delete_balancer(ls, name)
    got = _refusal(lambda: query(60, 10))
    _expect_refusal(got, "NotFoundException", "The LoadBalancer does not exist: sim2real-behav-lb-", "",
                    "a metric query on the deleted balancer")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
