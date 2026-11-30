"""alarms-for-metric-unit-filter-excludes-a-mismatched-unit-alarm."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "alarms-for-metric-unit-filter-excludes-a-mismatched-unit-alarm"
GROUP = "alarm-lookup"
SERVICES = ["cloudwatch"]


@tags("axis:happy-path", "cap:c2", "concern:metrics", "plane:control")
def run(ctx) -> None:
    """DescribeAlarmsForMetric's optional Unit parameter is a filter, not decoration: of two
    alarms on the same metric that differ only in Unit, each is returned only by the lookup
    scoped to its own Unit, and neither by a lookup naming a third unit neither alarm declared.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_DescribeAlarmsForMetric.html
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-cwunit-ns-")
    metric = "Latency"
    dims = [{"Name": "Service", "Value": "checkout"}]
    ms_name = ctx.unique_name("sim2real-cwunit-ms-")
    sec_name = ctx.unique_name("sim2real-cwunit-sec-")

    common = dict(
        Namespace=namespace, MetricName=metric, Dimensions=dims, Statistic="Maximum",
        Period=60, EvaluationPeriods=1, Threshold=10.0,
        ComparisonOperator="GreaterThanThreshold", ActionsEnabled=False,
    )
    cw.put_metric_alarm(AlarmName=ms_name, Unit="Milliseconds",
                         Tags=[{"Key": "sim2real-check", "Value": CHECK}], **common)
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[ms_name]))
    cw.put_metric_alarm(AlarmName=sec_name, Unit="Seconds",
                         Tags=[{"Key": "sim2real-check", "Value": CHECK}], **common)
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[sec_name]))

    def lookup(**filters):
        found = cw.describe_alarms_for_metric(
            Namespace=namespace, MetricName=metric, Dimensions=dims, Statistic="Maximum",
            Period=60, **filters
        )["MetricAlarms"]
        return sorted(a["AlarmName"] for a in found)

    cases = {
        "unfiltered": ({}, sorted([ms_name, sec_name])),
        "Unit=Milliseconds": ({"Unit": "Milliseconds"}, [ms_name]),
        "Unit=Seconds": ({"Unit": "Seconds"}, [sec_name]),
        "Unit=Bytes (neither alarm's unit)": ({"Unit": "Bytes"}, []),
    }
    got = {label: lookup(**kw) for label, (kw, _) in cases.items()}
    want = {label: expected for label, (_, expected) in cases.items()}
    assert got == want, (
        f"Unit-scoped DescribeAlarmsForMetric lookups returned {got!r}, expected {want!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
