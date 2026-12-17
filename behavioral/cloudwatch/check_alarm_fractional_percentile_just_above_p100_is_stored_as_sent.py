"""alarm-fractional-percentile-just-above-p100-is-stored-as-sent."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alarm-fractional-percentile-just-above-p100-is-stored-as-sent"
GROUP = "alarm-statistics"
SERVICES = ["cloudwatch"]

_ARN = re.compile(r"^arn:aws[a-z-]*:cloudwatch:[a-z0-9-]+:\d{12}:alarm:sim2real-pctl-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _put(cw, name: str, namespace: str, extended: str) -> None:
    cw.put_metric_alarm(
        AlarmName=name,
        Namespace=namespace,
        MetricName="LatencyMs",
        ExtendedStatistic=extended,
        Period=60,
        EvaluationPeriods=1,
        Threshold=250.0,
        ComparisonOperator="GreaterThanThreshold",
        TreatMissingData="notBreaching",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )


def _refusal(fn) -> tuple:
    """(HTTP status, code, message) of the refusal ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"expected the put to be refused, but it succeeded: {result!r}")


def _described(cw, name: str) -> list:
    return cw.describe_alarms(AlarmNames=[name], AlarmTypes=["MetricAlarm"])["MetricAlarms"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutMetricAlarm accepts the percentiles p100.99 and p100.01 on a static-threshold alarm,
    and DescribeAlarms returns each alarm with ExtendedStatistic exactly as sent and no Statistic;
    the whole-number neighbour p101 is refused and leaves no alarm.
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("AlarmEdge/")

    for extended in ("p100.99", "p100.01"):
        name = ctx.unique_name("sim2real-pctl-")
        assert _described(cw, name) == [], f"alarm {name!r} exists before it was put"
        _put(cw, name, namespace, extended)
        ctx.on_cleanup(_teardown(lambda n=name: cw.delete_alarms(AlarmNames=[n]), "ResourceNotFound"))

        alarms = _described(cw, name)
        assert len(alarms) == 1, f"DescribeAlarms returned {len(alarms)} alarms for {extended!r}"
        alarm = alarms[0]
        assert _ARN.match(alarm["AlarmArn"]), f"AlarmArn has an unexpected shape: {alarm['AlarmArn']!r}"
        assert alarm["ExtendedStatistic"] == extended, (
            f"ExtendedStatistic stored as {alarm.get('ExtendedStatistic')!r}, sent {extended!r}"
        )
        assert "Statistic" not in alarm, f"a percentile alarm also carries Statistic {alarm.get('Statistic')!r}"
        assert (alarm["Namespace"], alarm["MetricName"]) == (namespace, "LatencyMs"), (
            f"metric stored as {(alarm['Namespace'], alarm['MetricName'])!r}"
        )
        assert (alarm["Threshold"], alarm["ComparisonOperator"]) == (250.0, "GreaterThanThreshold"), (
            f"threshold stored as {(alarm['Threshold'], alarm['ComparisonOperator'])!r}"
        )

    refused = ctx.unique_name("sim2real-pctl-")
    # Registered before the put, so a target that wrongly accepts p101 still has its alarm removed.
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[refused]), "ResourceNotFound"))
    got = _refusal(lambda: _put(cw, refused, namespace, "p101"))
    assert got == (400, "InvalidParameterValue", "The value p101 for parameter ExtendedStatistic is not supported."), (
        f"p101 was answered {got!r}"
    )
    assert _described(cw, refused) == [], "the refused p101 put left an alarm behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
