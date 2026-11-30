"""reputting-an-unchanged-health-alarm-is-an-idempotent-upsert."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "reputting-an-unchanged-health-alarm-is-an-idempotent-upsert"
GROUP = "reset-idempotency"
SERVICES = ["cloudwatch"]


@tags("axis:happy-path", "cap:c1", "concern:metrics", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Re-putting two unchanged metric alarms is an idempotent upsert: no error, no duplicates, and
    the prefix listing still shows the same two configurations in INSUFFICIENT_DATA.
    """
    cw = ctx.client("cloudwatch")
    cluster = ctx.unique_name("sim2real-rshealth-")
    cid = {"Name": "ClusterIdentifier", "Value": cluster}
    specs = {
        f"{cluster}-HealthStatus-All": dict(
            Dimensions=[cid], Period=300, Threshold=0.5, ComparisonOperator="GreaterThanThreshold"),
        f"{cluster}-HealthStatus-Leader": dict(
            Dimensions=[cid, {"Name": "NodeID", "Value": "Leader"}], Period=1800, Threshold=1.0,
            ComparisonOperator="LessThanThreshold"),
    }
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=sorted(specs)))

    def construct():
        for name, spec in specs.items():
            cw.put_metric_alarm(AlarmName=name, Namespace="AWS/Redshift", MetricName="HealthStatus",
                                Statistic="Average", EvaluationPeriods=1, DatapointsToAlarm=1,
                                ActionsEnabled=True, **spec)

    def snapshot():
        found = cw.describe_alarms(AlarmNamePrefix=cluster)["MetricAlarms"]
        return sorted((a["AlarmName"], a["Period"], a["Threshold"], a["ComparisonOperator"],
                       len(a["Dimensions"]), a["StateValue"]) for a in found)

    construct()
    first = snapshot()
    assert first == [
        (f"{cluster}-HealthStatus-All", 300, 0.5, "GreaterThanThreshold", 1, "INSUFFICIENT_DATA"),
        (f"{cluster}-HealthStatus-Leader", 1800, 1.0, "LessThanThreshold", 2, "INSUFFICIENT_DATA"),
    ], f"the first construction should yield the two declared alarms, got {first!r}"
    construct()
    second = snapshot()
    assert second == first, f"a second identical construction changed the estate: {first!r} -> {second!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
