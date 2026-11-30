"""alarms-for-metric-filter-by-statistic-and-period."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "alarms-for-metric-filter-by-statistic-and-period"
GROUP = "alarm-lookup"
SERVICES = ["cloudwatch"]

_NS = "AWS/Redshift"
_METRIC = "HealthStatus"


@tags("axis:happy-path", "cap:c2", "concern:metrics", "plane:control")
def run(ctx) -> None:
    """DescribeAlarmsForMetric's Statistic and Period narrow the match, alone and composed: a
    mismatched value on either excludes the alarm, and an emulator that ignores them returns it
    regardless.
    """
    cw = ctx.client("cloudwatch")
    cluster = ctx.unique_name("sim2real-rshealth-")
    dims = [{"Name": "ClusterIdentifier", "Value": cluster}]
    name = f"{cluster}-HealthStatus-All"
    cw.put_metric_alarm(
        AlarmName=name, Namespace=_NS, MetricName=_METRIC, Dimensions=dims, Statistic="Average",
        Period=300, EvaluationPeriods=1, DatapointsToAlarm=1, Threshold=0.5,
        ComparisonOperator="GreaterThanThreshold", ActionsEnabled=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[name]))

    def lookup(**filters):
        found = cw.describe_alarms_for_metric(
            Namespace=_NS, MetricName=_METRIC, Dimensions=dims, **filters
        )["MetricAlarms"]
        return [a["AlarmName"] for a in found]

    cases = {
        "unfiltered": ({}, [name]),
        "Statistic=Average": ({"Statistic": "Average"}, [name]),
        "Statistic=Maximum": ({"Statistic": "Maximum"}, []),
        "Period=300": ({"Period": 300}, [name]),
        "Period=60": ({"Period": 60}, []),
        "Average+300": ({"Statistic": "Average", "Period": 300}, [name]),
        "Average+60": ({"Statistic": "Average", "Period": 60}, []),
    }
    got = {label: lookup(**kw) for label, (kw, _) in cases.items()}
    want = {label: expected for label, (_, expected) in cases.items()}
    assert got == want, f"filtered lookups returned {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
