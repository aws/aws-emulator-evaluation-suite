"""alarms-for-metric-extended-statistic-filter-separates-percentile-and-average-alarms."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alarms-for-metric-extended-statistic-filter-separates-percentile-and-average-alarms"
GROUP = "alarm-lookup"
SERVICES = ["cloudwatch"]

_METRIC = "QueryDuration"


@tags("axis:happy-path", "cap:c2", "concern:metrics", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeAlarmsForMetric filtered by ExtendedStatistic returns only the alarm on that
    percentile, and a Statistic filter only the standard-statistic alarm, over one metric identity.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_DescribeAlarmsForMetric.html
    """
    cw = ctx.client("cloudwatch")
    cluster = ctx.unique_name("sim2real-rshealth-")
    namespace = ctx.unique_name("Sim2RealAlarmsForMetric")
    dims = [{"Name": "ClusterIdentifier", "Value": cluster}]
    names = {"p90": f"{cluster}-QueryDuration-p90", "avg": f"{cluster}-QueryDuration-avg"}
    common = dict(
        Namespace=namespace, MetricName=_METRIC, Dimensions=dims, Period=300, EvaluationPeriods=1,
        Threshold=5000.0, ComparisonOperator="GreaterThanThreshold", ActionsEnabled=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    cw.put_metric_alarm(AlarmName=names["p90"], ExtendedStatistic="p90", **common)
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[names["p90"]]), "ResourceNotFound"))
    cw.put_metric_alarm(AlarmName=names["avg"], Statistic="Average", **common)
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[names["avg"]]), "ResourceNotFound"))

    def lookup(**filters):
        found = cw.describe_alarms_for_metric(
            Namespace=namespace, MetricName=_METRIC, Dimensions=dims, **filters
        )["MetricAlarms"]
        return sorted(a["AlarmName"] for a in found)

    cases = {
        "unfiltered": ({}, sorted(names.values())),
        "ExtendedStatistic=p90": ({"ExtendedStatistic": "p90"}, [names["p90"]]),
        "ExtendedStatistic=p99": ({"ExtendedStatistic": "p99"}, []),
        "Statistic=Average": ({"Statistic": "Average"}, [names["avg"]]),
        "Statistic=Maximum": ({"Statistic": "Maximum"}, []),
        "ExtendedStatistic=p90 + Period=300": ({"ExtendedStatistic": "p90", "Period": 300}, [names["p90"]]),
        "ExtendedStatistic=p90 + Period=60": ({"ExtendedStatistic": "p90", "Period": 60}, []),
    }
    got = {label: lookup(**kw) for label, (kw, _) in cases.items()}
    want = {label: expected for label, (_, expected) in cases.items()}
    assert got == want, f"filtered lookups returned {got!r}, expected {want!r}"

    (p90,) = cw.describe_alarms_for_metric(
        Namespace=namespace, MetricName=_METRIC, Dimensions=dims, ExtendedStatistic="p90"
    )["MetricAlarms"]
    assert p90.get("ExtendedStatistic") == "p90" and "Statistic" not in p90, (
        f"the percentile alarm should carry ExtendedStatistic='p90' and no Statistic, got "
        f"ExtendedStatistic={p90.get('ExtendedStatistic')!r} Statistic={p90.get('Statistic')!r}"
    )

    (avg,) = cw.describe_alarms_for_metric(
        Namespace=namespace, MetricName=_METRIC, Dimensions=dims, Statistic="Average"
    )["MetricAlarms"]
    assert avg.get("Statistic") == "Average" and "ExtendedStatistic" not in avg, (
        f"the standard-statistic alarm should carry Statistic='Average' and no ExtendedStatistic, "
        f"got Statistic={avg.get('Statistic')!r} ExtendedStatistic={avg.get('ExtendedStatistic')!r}"
    )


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
