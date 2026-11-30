"""health-alarm-round-trips-declared-fields-and-omits-treat-missing-data."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "health-alarm-round-trips-declared-fields-and-omits-treat-missing-data"
GROUP = "alarm-config"
SERVICES = ["cloudwatch"]


@tags("axis:happy-path", "cap:c1", "concern:metrics", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeAlarms echoes every declared alarm field, empty action lists and INSUFFICIENT_DATA,
    and omits undeclared fields: a defaulted TreatMissingData would change how the alarm evaluates.
    """
    cw = ctx.client("cloudwatch")
    cluster = ctx.unique_name("sim2real-rshealth-")
    name = f"{cluster}-HealthStatus-All"
    description = f"Alarm for {cluster} when cluster is unhealthy for more than 5 minutes"
    cw.put_metric_alarm(
        AlarmName=name, AlarmDescription=description, Namespace="AWS/Redshift",
        MetricName="HealthStatus", Dimensions=[{"Name": "ClusterIdentifier", "Value": cluster}],
        Statistic="Average", Period=300, EvaluationPeriods=1, DatapointsToAlarm=1, Threshold=0.5,
        ComparisonOperator="GreaterThanThreshold", ActionsEnabled=True,
    )
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[name]))

    found = cw.describe_alarms(AlarmNames=[name])["MetricAlarms"]
    assert len(found) == 1, f"the alarm should describe exactly once, got {found!r}"
    alarm = found[0]
    declared = {k: alarm.get(k) for k in (
        "AlarmName", "AlarmDescription", "Namespace", "MetricName", "Statistic", "Period",
        "EvaluationPeriods", "DatapointsToAlarm", "Threshold", "ComparisonOperator", "ActionsEnabled",
    )}
    want = {
        "AlarmName": name, "AlarmDescription": description, "Namespace": "AWS/Redshift",
        "MetricName": "HealthStatus", "Statistic": "Average", "Period": 300,
        "EvaluationPeriods": 1, "DatapointsToAlarm": 1, "Threshold": 0.5,
        "ComparisonOperator": "GreaterThanThreshold", "ActionsEnabled": True,
    }
    assert declared == want, f"the alarm describes as {declared!r}, declared {want!r}"
    assert alarm["Dimensions"] == [{"Name": "ClusterIdentifier", "Value": cluster}], (
        f"dimensions should round-trip as a list of one map, got {alarm['Dimensions']!r}"
    )
    actions = {k: alarm.get(k) for k in ("AlarmActions", "OKActions", "InsufficientDataActions")}
    assert actions == {"AlarmActions": [], "OKActions": [], "InsufficientDataActions": []}, (
        f"no actions were declared, so all three lists should be present and empty: {actions!r}"
    )
    assert alarm["StateValue"] == "INSUFFICIENT_DATA", (
        f"a new alarm with no datapoints starts INSUFFICIENT_DATA, got {alarm['StateValue']!r}"
    )
    assert alarm["AlarmArn"].endswith(f":alarm:{name}"), f"AlarmArn is {alarm['AlarmArn']!r}"
    present = sorted(k for k in ("TreatMissingData", "Unit", "ExtendedStatistic",
                                 "EvaluateLowSampleCountPercentile", "ThresholdMetricId")
                     if k in alarm)
    assert present == [], f"omitted fields must stay absent, but DescribeAlarms returned {present!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
