"""albos-put-metric-alarm-with-an-unknown-missing-data-policy-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "albos-put-metric-alarm-with-an-unknown-missing-data-policy-rejected"
GROUP = "validation"
SERVICES = ['cloudwatch']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutMetricAlarm rejects TreatMissingData='breach' with ValidationError, creates nothing and
    writes no alarm history; 'breaching' is accepted and recorded as a ConfigurationUpdate entry.

    """
    cw = ctx.client("cloudwatch")
    tok = ctx.unique_name("sim2real-albos-")
    dims = [{"Name": "TargetGroup", "Value": f"targetgroup/{tok}/0000000000000000"},
            {"Name": "LoadBalancer", "Value": f"app/{tok}/0000000000000000"}]
    bad, good = f"{tok}-tmd-bad", f"{tok}-tmd-good"
    for n in (bad, good):
        ctx.on_cleanup(lambda n=n: cw.delete_alarms(AlarmNames=[n]))
    code, message = _error(lambda: cw.put_metric_alarm(AlarmName=bad, Dimensions=dims,
                                                        TreatMissingData="breach", **_UPSTREAM_ALARM))
    assert code == "ValidationError", f"TreatMissingData='breach' should be ValidationError, got {code!r}"
    assert message == (
        "The value breach is not supported for TreatMissingData parameter. "
        "Supported values are [breaching, notBreaching, ignore, missing]."
    ), message
    left = cw.describe_alarms(AlarmNames=[bad])["MetricAlarms"]
    assert left == [], f"the refused alarm must not exist, describe returned {left!r}"
    history = cw.describe_alarm_history(AlarmName=bad)["AlarmHistoryItems"]
    assert history == [], f"a refused PutMetricAlarm must leave no alarm history, got {history!r}"

    cw.put_metric_alarm(AlarmName=good, Dimensions=dims, TreatMissingData="breaching", **_UPSTREAM_ALARM)
    assert _alarm(cw, good)["TreatMissingData"] == "breaching", f"the control reads {_alarm(cw, good)!r}"
    recorded = _poll(
        lambda: cw.describe_alarm_history(AlarmName=good, HistoryItemType="ConfigurationUpdate")["AlarmHistoryItems"],
        lambda items: len(items) >= 1, timeout_s=30.0, interval_s=2.0,
        description=f"a ConfigurationUpdate history entry for the accepted control {good}",
    )
    assert recorded[0]["HistoryItemType"] == "ConfigurationUpdate", (
        f"the accepted control's creation should be recorded in alarm history, got {recorded!r}"
    )


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Bounded poll; raises AssertionError quoting the last observation."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


#: The alarm: UnHealthyHostCount Maximum over 1 minute, > 0 for 2 of 2 periods.
_UPSTREAM_ALARM = {"Namespace": "AWS/ApplicationELB", "MetricName": "UnHealthyHostCount",
                   "Statistic": "Maximum", "Period": 60, "EvaluationPeriods": 2, "Threshold": 0.0,
                   "ComparisonOperator": "GreaterThanThreshold"}


def _alarm(cw, name):
    found = cw.describe_alarms(AlarmNames=[name], AlarmTypes=["MetricAlarm"])["MetricAlarms"]
    assert len(found) == 1, f"alarm {name!r} should be described exactly once, got {found!r}"
    return found[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
