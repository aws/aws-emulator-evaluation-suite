"""delete-monitor-active-monitor-rejected."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "delete-monitor-active-monitor-rejected"
GROUP = "lifecycle"
SERVICES = ["internetmonitor"]


def _undo(action, *gone_codes: str):
    """A teardown that runs ``action()``; only the listed not-found codes mean already gone."""

    def call() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return call


def _status_of(im, monitor):
    return im.get_monitor(MonitorName=monitor)["Status"]


def _await_status(im, monitor, wanted, budget_s=180.0):
    """Poll GetMonitor until its Status is ``wanted``; raise quoting the last status seen."""
    stop_at = time.monotonic() + budget_s
    while True:
        current = _status_of(im, monitor)
        if current == wanted:
            return
        if time.monotonic() > stop_at:
            raise AssertionError(f"monitor stayed {current!r} instead of reaching {wanted!r}")
        time.sleep(2.0)


def _disable_then_delete(im, monitor):
    """Disable the monitor, wait for INACTIVE, then delete it."""
    im.update_monitor(MonitorName=monitor, Status="INACTIVE")
    _await_status(im, monitor, "INACTIVE")
    im.delete_monitor(MonitorName=monitor)


def _clear_log_groups(logs, monitor):
    """Remove log groups the service keeps under the monitor's own prefix."""
    found = logs.get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=f"/aws/internet-monitor/{monitor}/"
    )
    for name in [g["logGroupName"] for page in found for g in page["logGroups"]]:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


def _refused(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call should have been refused but answered {answer!r}")


def _gone(im, monitor, budget_s=120.0):
    """Poll GetMonitor until it refuses; return that ``(code, message)``."""
    stop_at = time.monotonic() + budget_s
    while True:
        try:
            seen = im.get_monitor(MonitorName=monitor)["Status"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        if time.monotonic() > stop_at:
            raise AssertionError(f"the deleted monitor still reads with status {seen!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteMonitor refuses an ACTIVE monitor with ValidationException and leaves it ACTIVE;
    once the monitor is disabled to INACTIVE the same delete succeeds and the monitor is gone.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-IM-get-started.delete-monitor.html
    """
    im = ctx.client("internetmonitor")
    logs = ctx.client("logs")
    monitor = ctx.unique_name("sim2real-imdel-")
    ctx.on_cleanup(lambda m=monitor: _clear_log_groups(logs, m))
    im.create_monitor(
        MonitorName=monitor, TrafficPercentageToMonitor=1, Tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(
        _undo(lambda m=monitor: _disable_then_delete(im, m), "ResourceNotFoundException")
    )
    _await_status(im, monitor, "ACTIVE")

    code, message = _refused(lambda: im.delete_monitor(MonitorName=monitor))
    assert (code, message) == (
        "ValidationException", f"monitor {monitor} must be in inactive state before deletion"
    ), (
        f"deleting an ACTIVE monitor drew {code!r} {message!r}"
    )

    kept = im.get_monitor(MonitorName=monitor)
    assert (kept["MonitorName"], kept["Status"]) == (monitor, "ACTIVE"), (
        f"after the refused delete the monitor reads {kept['MonitorName']!r} {kept['Status']!r}"
    )

    im.update_monitor(MonitorName=monitor, Status="INACTIVE")
    _await_status(im, monitor, "INACTIVE")
    im.delete_monitor(MonitorName=monitor)

    code, message = _gone(im, monitor)
    assert (code, message) == (
        "ResourceNotFoundException",
        f"No resource found for account {ctx.account} and resource monitor/{monitor}",
    ), (
        f"reading the deleted monitor drew {code!r} {message!r}"
    )

    code, message = _refused(lambda: im.update_monitor(MonitorName=monitor, Status="ACTIVE"))
    assert (code, message) == (
        "ResourceNotFoundException",
        f"No resource found for account {ctx.account} and resource monitor/{monitor}",
    ), (
        f"re-enabling the deleted monitor drew {code!r} {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
