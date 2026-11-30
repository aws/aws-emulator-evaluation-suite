"""put-metric-alarm-update-without-optional-fields-clears-them."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-metric-alarm-update-without-optional-fields-clears-them"
GROUP = "alarm-configuration"
SERVICES = ["cloudwatch"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Re-putting an alarm without TreatMissingData, Unit, DatapointsToAlarm or AlarmDescription
    clears all four: PutMetricAlarm overwrites the whole configuration, so a re-deploy that drops a
    field silently reverts the alarm to the default missing-data and M-of-N behaviour.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricAlarm.html
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-flint-") + "/Flint"
    name = ctx.unique_name("sim2real-latency-")
    common = {
        "AlarmName": name, "Namespace": namespace, "MetricName": "Time",
        "Dimensions": _dims("FrameQuartzLag"), "Statistic": "Average", "Period": 60,
        "EvaluationPeriods": 3, "Threshold": 15000.0, "ComparisonOperator": "GreaterThanThreshold",
        "ActionsEnabled": False,
    }
    declared = {
        "TreatMissingData": "notBreaching", "Unit": "Milliseconds", "DatapointsToAlarm": 2,
        "AlarmDescription": "end-to-end frame lag over 15 s for 2 of 3 minutes",
    }
    cw.put_metric_alarm(Tags=_TAGS, **common, **declared)
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[name]), "ResourceNotFound"))

    first = _alarm(cw, name)
    got = {k: first.get(k) for k in declared}
    assert got == declared, f"the declared optional fields read back as {got!r}, expected {declared!r}"

    cw.put_metric_alarm(**common)

    second = _alarm(cw, name)
    assert (second["Threshold"], second["EvaluationPeriods"], second["Statistic"]) == (
        15000.0, 3, "Average"
    ), (
        f"the re-put kept the same core config; it reads back Threshold={second.get('Threshold')!r} "
        f"EvaluationPeriods={second.get('EvaluationPeriods')!r} Statistic={second.get('Statistic')!r}"
    )
    kept = {k: second[k] for k in declared if k in second and second[k] not in ("", None)}
    assert kept == {}, (
        f"the re-put omitted {sorted(declared)!r}, so each must be cleared, but DescribeAlarms still "
        f"reports {kept!r}: PutMetricAlarm replaces the configuration, it does not merge it"
    )
    assert second["AlarmConfigurationUpdatedTimestamp"] >= first["AlarmConfigurationUpdatedTimestamp"], (
        f"the configuration timestamp went backwards: {first['AlarmConfigurationUpdatedTimestamp']!r} "
        f"-> {second['AlarmConfigurationUpdatedTimestamp']!r}"
    )


#: Every alarm this check creates carries this tag.
_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _dims(operation: str) -> list[dict]:
    """The two-dimension identity the scenario's service publishes every Time datum under."""
    return [{"Name": "Camera_name", "Value": "ALL"}, {"Name": "Operation", "Value": operation}]


def _alarm(cw, name: str) -> dict:
    """The one MetricAlarm named `name`; fails when it is not described exactly once."""
    found = cw.describe_alarms(AlarmNames=[name], AlarmTypes=["MetricAlarm"])["MetricAlarms"]
    assert len(found) == 1, f"alarm {name!r} should be described exactly once, got {found!r}"
    return found[0]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
