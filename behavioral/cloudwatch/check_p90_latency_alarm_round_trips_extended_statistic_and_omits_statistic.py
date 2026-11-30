"""p90-latency-alarm-round-trips-extended-statistic-and-omits-statistic."""

from __future__ import annotations


from behavioral_harness import tags

CHECK = "p90-latency-alarm-round-trips-extended-statistic-and-omits-statistic"
GROUP = "alarm-configuration"
SERVICES = ["cloudwatch"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A percentile latency alarm reads back with ExtendedStatistic p90 and no Statistic key.

    Its ordered dimensions survive, an omitted DatapointsToAlarm stays absent, ActionsEnabled is true."""
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-flint-") + "/Flint"
    name = ctx.unique_name("sim2real-service-latency-")
    declared = {
        "AlarmDescription": "P90 frame-to-dependency latency in milliseconds",
        "Namespace": namespace,
        "MetricName": "Time",
        "Dimensions": _dims("FrameQuartzLag"),
        "ExtendedStatistic": "p90",
        "Period": 60,
        "EvaluationPeriods": 3,
        "Threshold": 15000.0,
        "ComparisonOperator": "GreaterThanThreshold",
        "Unit": "Milliseconds",
        "TreatMissingData": "notBreaching",
    }
    cw.put_metric_alarm(Tags=_TAGS, AlarmName=name, **declared)
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[name]))

    alarm = _alarm(cw, name)
    assert alarm is not None, f"alarm {name!r} is not listed by DescribeAlarms after PutMetricAlarm"
    got = {k: alarm.get(k) for k in declared}
    assert got == declared, f"DescribeAlarms reports {got!r}, the alarm declared {declared!r}"
    assert "Statistic" not in alarm, (
        f"a percentile alarm must not report a Statistic key, got {alarm.get('Statistic')!r}"
    )
    assert "DatapointsToAlarm" not in alarm, (
        f"DatapointsToAlarm was omitted but DescribeAlarms reports "
        f"{alarm.get('DatapointsToAlarm')!r} -- an omission must stay an omission"
    )
    assert alarm["ActionsEnabled"] is True, (
        f"ActionsEnabled defaults to true, got {alarm.get('ActionsEnabled')!r}"
    )
    actions = (alarm["AlarmActions"], alarm["OKActions"], alarm["InsufficientDataActions"])
    assert actions == ([], [], []), f"no actions were declared, DescribeAlarms reports {actions!r}"
    assert alarm["AlarmArn"].split(":")[3:] == [ctx.region, ctx.account, "alarm", name], (
        f"AlarmArn {alarm['AlarmArn']!r} does not name this region, account and alarm"
    )


# ===== helpers =====
#: Every alarm this check creates carries this tag, so a leftover is findable by tag.
_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _dims(operation: str) -> list[dict]:
    """The two-dimension identity the scenario's service publishes every Time datum under."""
    return [{"Name": "Camera_name", "Value": "ALL"}, {"Name": "Operation", "Value": operation}]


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
