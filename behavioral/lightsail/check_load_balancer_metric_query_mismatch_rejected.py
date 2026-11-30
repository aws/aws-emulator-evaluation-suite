"""load-balancer-metric-query-mismatch-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "load-balancer-metric-query-mismatch-rejected"
GROUP = "metrics"
SERVICES = ["lightsail"]


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the query was accepted, answering {answer!r}")


def _balancer(ls, name: str):
    """The load balancer ``name``, or None once Lightsail no longer knows it."""
    try:
        return ls.get_load_balancer(loadBalancerName=name)["loadBalancer"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _settled(ls, name: str, budget_s: float):
    """Poll until the balancer has left ``provisioning``."""
    deadline = time.monotonic() + budget_s
    while True:
        lb = _balancer(ls, name)
        if lb is not None and lb["state"] != "provisioning":
            return lb
        if time.monotonic() > deadline:
            raise AssertionError(f"load balancer {name} still {lb and lb['state']!r} after {budget_s}s")
        time.sleep(2)


def _remove(ls, name: str) -> None:
    try:
        ls.delete_load_balancer(loadBalancerName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    deadline = time.monotonic() + 300
    while _balancer(ls, name) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"load balancer {name} still readable after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c5", "concern:metrics", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A metric query on a live load balancer is refused with InvalidInputException and its own
    message for an empty or unknown statistic list and a metric name a load balancer does not
    publish, while the same query with a published metric and statistic is answered."""
    ls = ctx.client("lightsail")
    name = ctx.unique_name("sim2real-behav-lslb-")

    ls.create_load_balancer(
        loadBalancerName=name, instancePort=80, tags=[{"key": "sim2real", "value": CHECK}]
    )
    ctx.on_cleanup(lambda: _remove(ls, name))
    lb = _settled(ls, name, budget_s=min(600.0, _wait_budget(ctx, 120)))
    assert lb["state"] in {"active", "active_impaired"}, f"load balancer settled as {lb['state']!r}"

    # A window that closes an hour before the balancer existed holds no datapoints.
    end = lb["createdAt"] - datetime.timedelta(hours=1)
    query = {
        "loadBalancerName": name,
        "metricName": "RequestCount",
        "startTime": end - datetime.timedelta(hours=1),
        "endTime": end,
        "period": 300,
        "unit": "Count",
        "statistics": ["Sum"],
    }
    control = ls.get_load_balancer_metric_data(**query)
    assert control["metricName"] == "RequestCount", f"control answered {control!r}"
    assert control["metricData"] == [], f"a window before creation held {control['metricData']!r}"

    stats = (
        "There were 1 issues found with your request. You must provide at least 1 statistic "
        "from the set Minimum, Maximum, Sum, Average, SampleCount."
    )
    metrics = (
        "There were 1 issues found with your request. Metric name must be one of "
        "ClientTLSNegotiationErrorCount, HealthyHostCount, UnhealthyHostCount, "
        "HTTPCode_LB_4XX_Count, HTTPCode_LB_5XX_Count, HTTPCode_Instance_2XX_Count, "
        "HTTPCode_Instance_3XX_Count, HTTPCode_Instance_4XX_Count, HTTPCode_Instance_5XX_Count, "
        "InstanceResponseTime, RejectedConnectionCount, RequestCount."
    )
    cases = [
        ({"statistics": []}, stats),
        ({"statistics": ["Median"]}, stats),
        ({"metricName": "CPUUtilization"}, metrics),
    ]
    for change, message in cases:
        code, got = _refusal(lambda c=change: ls.get_load_balancer_metric_data(**{**query, **c}))
        assert (code, got) == ("InvalidInputException", message), (
            f"query changed by {change!r} gave {code!r} {got!r}, expected "
            f"InvalidInputException {message!r}"
        )

    # A second published metric, with its own statistics, is answered for the same window.
    healthy = ls.get_load_balancer_metric_data(
        **{**query, "metricName": "HealthyHostCount", "statistics": ["Average", "Minimum"]}
    )
    assert healthy["metricName"] == "HealthyHostCount", f"HealthyHostCount answered {healthy!r}"

    again = ls.get_load_balancer_metric_data(**query)
    assert again["metricData"] == [], f"control after refusals answered {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
