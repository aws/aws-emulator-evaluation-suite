"""put-metric-alarm-with-statistic-and-extended-statistic-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-metric-alarm-with-statistic-and-extended-statistic-rejected"
GROUP = "alarm-validation"
SERVICES = ["cloudwatch"]


@tags(
    "axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control"
)
def run(ctx) -> None:
    """An update adding ExtendedStatistic to an alarm already keyed on Statistic is refused with the
    exact ValidationError message, leaving Statistic untouched; a well-formed update then swaps the
    two mutually-exclusive fields cleanly in each direction, clearing whichever one it omits.
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-flint-") + "/Flint"
    name = ctx.unique_name("sim2real-latency-switch-")
    common = {
        "Namespace": namespace, "MetricName": "Time", "Dimensions": _dims("FrameQuartzLag"),
        "Period": 60, "EvaluationPeriods": 3, "Threshold": 15000.0,
        "ComparisonOperator": "GreaterThanThreshold",
    }

    # positive control: the alarm starts out keyed on Statistic alone.
    cw.put_metric_alarm(Tags=_TAGS, AlarmName=name, Statistic="Average", **common)
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[name]))
    before = _alarm(cw, name)
    assert before is not None and before.get("Statistic") == "Average", (
        f"the control alarm should read back Statistic='Average', got {before!r}"
    )

    # break: an update naming BOTH Statistic and ExtendedStatistic on that same existing alarm.
    code, message = _error(lambda: cw.put_metric_alarm(
        AlarmName=name, Statistic="Average", ExtendedStatistic="p90", **common))
    assert (code, message) == (
        "ValidationError",
        "PutMetricAlarm request can not be made with both Statistic and ExtendedStatistic "
        "parameters. Only one of them should be present",
    ), f"the conflicting update raised ({code!r}, {message!r})"

    # the rejected update left the alarm's prior configuration exactly as it was.
    untouched = _alarm(cw, name)
    assert untouched is not None and untouched.get("Statistic") == "Average", (
        f"after the rejected update, Statistic should still read 'Average', got {untouched!r}"
    )
    assert "ExtendedStatistic" not in untouched, (
        f"the rejected update must not have added ExtendedStatistic, got {untouched!r}"
    )

    # restore as a corrected update: ExtendedStatistic alone succeeds and CLEARS Statistic.
    cw.put_metric_alarm(AlarmName=name, ExtendedStatistic="p90", **common)
    switched = _alarm(cw, name)
    assert switched is not None and switched.get("ExtendedStatistic") == "p90", (
        f"the corrected update should read back ExtendedStatistic='p90', got {switched!r}"
    )
    assert "Statistic" not in switched, (
        f"switching to ExtendedStatistic must clear the prior Statistic, got {switched!r}"
    )

    # the swap is symmetric: switching back to Statistic alone clears ExtendedStatistic in turn.
    cw.put_metric_alarm(AlarmName=name, Statistic="Average", **common)
    back = _alarm(cw, name)
    assert back is not None and back.get("Statistic") == "Average", (
        f"switching back should read back Statistic='Average', got {back!r}"
    )
    assert "ExtendedStatistic" not in back, (
        f"switching back to Statistic must clear the prior ExtendedStatistic, got {back!r}"
    )


#: Every alarm this check creates carries this tag.
_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _dims(operation: str) -> list[dict]:
    """The two-dimension identity the scenario's service publishes every Time datum under."""
    return [{"Name": "Camera_name", "Value": "ALL"}, {"Name": "Operation", "Value": operation}]


def _error(fn) -> tuple[str, str]:
    """The (Code, Message) of the ClientError fn() raises; RAISES when the call succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call succeeded; real AWS rejects it: {result!r}")


def _alarm(cw, name: str):
    """The one MetricAlarm named `name`, or None. Paginated: several alarms may share the account."""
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
