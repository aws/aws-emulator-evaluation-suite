"""put-metric-alarm-with-a-45-second-period-rejected."""

from __future__ import annotations


from behavioral_harness import tags

CHECK = "put-metric-alarm-with-a-45-second-period-rejected"
GROUP = "alarm-validation"
SERVICES = ["cloudwatch"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A 45 s Period is refused ValidationError, naming the legal grammar, on a percentile
    (ExtendedStatistic) alarm -- the same 10/20/30/multiple-of-60 rule a plain-statistic alarm
    enforces -- while 30 s and 60 s are both accepted and echoed.
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-flint-") + "/Flint"
    broken = ctx.unique_name("sim2real-latency-45s-")
    common = {
        "Namespace": namespace, "MetricName": "Time", "Dimensions": _dims("FrameQuartzLag"),
        "ExtendedStatistic": "p90", "EvaluationPeriods": 3, "Threshold": 15000.0,
        "ComparisonOperator": "GreaterThanThreshold",
    }
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[broken]))
    code, message = _error(lambda: cw.put_metric_alarm(Tags=_TAGS, AlarmName=broken, Period=45, **common))
    assert code == "ValidationError", f"Period=45 should be refused ValidationError, got {code!r}"
    assert message == "Period must be 10, 20, 30 or a multiple of 60", (
        f"the rejection must name the legal grammar, got {message!r}"
    )
    assert _alarm(cw, broken) is None, f"the refused request still created alarm {broken!r}"

    for period in (30, 60):
        name = ctx.unique_name(f"sim2real-latency-{period}s-")
        cw.put_metric_alarm(Tags=_TAGS, AlarmName=name, Period=period, **common)
        ctx.on_cleanup(lambda n=name: cw.delete_alarms(AlarmNames=[n]))
        ok = _alarm(cw, name)
        assert ok is not None and ok.get("Period") == period, (
            f"the control Period={period} should be created and echoed, got {ok!r}"
        )


#: Every alarm this check creates carries this tag.
_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _dims(operation: str) -> list[dict]:
    """The two-dimension identity the scenario's service publishes every Time datum under."""
    return [{"Name": "Camera_name", "Value": "ALL"}, {"Name": "Operation", "Value": operation}]


def _error(fn) -> tuple[str, str]:
    """The (code, message) of the ClientError fn() raises; RAISES when the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _alarm(cw, name: str):
    """The one MetricAlarm named `name`, or None. Paginated since many alarms may exist."""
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
