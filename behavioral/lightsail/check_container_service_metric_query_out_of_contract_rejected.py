"""container-service-metric-query-out-of-contract-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "container-service-metric-query-out-of-contract-rejected"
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


def _service(ls, name: str):
    """The container service ``name``, or None once Lightsail no longer knows it."""
    try:
        return ls.get_container_services(serviceName=name)["containerServices"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _await_state(ls, name: str, wanted: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        svc = _service(ls, name)
        if svc is not None and svc["state"] == wanted:
            return svc
        if time.monotonic() > deadline:
            state = None if svc is None else svc["state"]
            raise AssertionError(f"container service {name} is {state!r}, not {wanted} in {budget_s}s")
        time.sleep(2)


def _remove(ls, name: str) -> None:
    """Delete the service once it has left PENDING (a pending one refuses deletion), then wait."""
    deadline = time.monotonic() + 600
    svc = _service(ls, name)
    while svc is not None and svc["state"] == "PENDING":
        if time.monotonic() > deadline:
            raise AssertionError(f"container service {name} still PENDING; not deleted")
        time.sleep(2)
        svc = _service(ls, name)
    if svc is None:
        return
    try:
        ls.delete_container_service(serviceName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    while _service(ls, name) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"container service {name} still listed after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c5", "concern:metrics", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A metric query on a live container service is refused with InvalidInputException and its own
    message for a sub-minute period, an inverted window, an unknown metric or statistic, and a
    service name that does not exist, while the legal neighbour of each query is answered."""
    ls = ctx.client("lightsail")
    # The SDK checks the period minimum itself; the service's own refusal is the subject here.
    raw = ctx.client("lightsail", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-behav-lscs-")
    absent = ctx.unique_name("sim2real-behav-lscs-none-")

    ls.create_container_service(
        serviceName=name, power="nano", scale=1, tags=[{"key": "sim2real", "value": CHECK}]
    )
    ctx.on_cleanup(lambda: _remove(ls, name))
    svc = _await_state(ls, name, "READY", budget_s=min(600.0, _wait_budget(ctx, 120)))

    # A window that closes an hour before the service existed holds no datapoints.
    end = svc["createdAt"] - datetime.timedelta(hours=1)
    query = {
        "serviceName": name,
        "metricName": "CPUUtilization",
        "startTime": end - datetime.timedelta(hours=1),
        "endTime": end,
        "period": 60,
        "statistics": ["Average", "Maximum"],
    }

    control = raw.get_container_service_metric_data(**query)
    assert control["metricName"] == "CPUUtilization", f"control answered {control!r}"
    assert control["metricData"] == [], f"a window before creation held {control['metricData']!r}"
    memory = raw.get_container_service_metric_data(**{**query, "metricName": "MemoryUtilization"})
    assert memory["metricName"] == "MemoryUtilization", f"MemoryUtilization answered {memory!r}"

    cases = [
        ({"period": 59}, "Period must be between 60 and 86400 and must be a multiple of 60"),
        ({"startTime": query["endTime"], "endTime": query["startTime"]},
         "startTime must be before endTime"),
        ({"metricName": "RequestCount"},
         'Metric "RequestCount" is not one of valid metric values: CPUUtilization, MemoryUtilization'),
        ({"statistics": ["Median"]},
         'Statistic "Median" is not one of valid metric statistic values: '
         "SampleCount, Average, Sum, Minimum, Maximum"),
        ({"serviceName": absent}, f'Resource with name "{absent}" does not exist.'),
    ]
    for change, message in cases:
        code, got = _refusal(lambda c=change: raw.get_container_service_metric_data(**{**query, **c}))
        assert (code, got) == ("InvalidInputException", message), (
            f"query changed by {sorted(change)} gave {code!r} {got!r}, expected "
            f"InvalidInputException {message!r}"
        )

    # The refusals left the service as it was: still READY and still answering the control.
    after = _service(ls, name)
    assert after is not None and after["state"] == "READY", f"service after refusals: {after!r}"
    again = raw.get_container_service_metric_data(**query)
    assert again["metricData"] == [], f"control after refusals answered {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
