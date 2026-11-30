"""put-metric-alarm-with-unsupported-percentile-rejected."""

from __future__ import annotations


from behavioral_harness import tags

CHECK = "put-metric-alarm-with-unsupported-percentile-rejected"
GROUP = "alarm-validation"
SERVICES = ["cloudwatch"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ExtendedStatistic of p101 is refused InvalidParameterValue; p99.9 is accepted.

    The service parses the percentile grammar: a value past 100 is refused with its exact
    message and nothing created, while a fractional percentile in range is echoed verbatim.
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-flint-") + "/Flint"
    broken = ctx.unique_name("sim2real-latency-p101-")
    control = ctx.unique_name("sim2real-latency-p999-")
    common = {
        "Namespace": namespace, "MetricName": "Time", "Dimensions": _dims("FrameQuartzLag"),
        "Period": 60, "EvaluationPeriods": 3, "Threshold": 15000.0,
        "ComparisonOperator": "GreaterThanThreshold",
    }
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[broken]))
    code, message = _error(lambda: cw.put_metric_alarm(
        Tags=_TAGS, AlarmName=broken, ExtendedStatistic="p101", **common))
    assert code == "InvalidParameterValue", (
        f"ExtendedStatistic p101 should be refused InvalidParameterValue, got {code!r}: {message!r}"
    )
    assert message == (
        "The value p101 for parameter ExtendedStatistic is not supported."
    ), message
    assert _alarm(cw, broken) is None, f"the refused request still created alarm {broken!r}"

    cw.put_metric_alarm(Tags=_TAGS, AlarmName=control, ExtendedStatistic="p99.9", **common)
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[control]))
    ok = _alarm(cw, control)
    assert ok is not None and ok.get("ExtendedStatistic") == "p99.9", (
        f"the control (p99.9) should be created and echoed verbatim, got {ok!r}"
    )


#: Every alarm this check creates carries this tag.
_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _dims(operation: str) -> list[dict]:
    """The two-dimension identity the scenario's service publishes every Time datum under."""
    return [{"Name": "Camera_name", "Value": "ALL"}, {"Name": "Operation", "Value": operation}]


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; RAISES when the call succeeds, never returns a sentinel."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _alarm(cw, name: str):
    """The one MetricAlarm named `name`, or None. Paginated: the account may hold other alarms."""
    for page in cw.get_paginator("describe_alarms").paginate(
        AlarmNames=[name], AlarmTypes=["MetricAlarm"]
    ):
        for a in page["MetricAlarms"]:
            if a["AlarmName"] == name:
                return a
    return None


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
