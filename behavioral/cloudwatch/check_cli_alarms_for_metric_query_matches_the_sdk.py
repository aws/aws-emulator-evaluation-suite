"""cli-alarms-for-metric-query-matches-the-sdk."""

from __future__ import annotations

import subprocess

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "cli-alarms-for-metric-query-matches-the-sdk"
GROUP = "alarm-lookup"
SERVICES = ["cloudwatch"]

require_tools("aws")


@tags("axis:happy-path", "cap:c2", "concern:metrics", "plane:control")
def run(ctx) -> None:
    """`aws cloudwatch describe-alarms-for-metric` with shorthand --dimensions and --query reads the
    same alarm name, state, operator and threshold as the SDK, for one- and two-dimension alarms.
    """
    cw = ctx.client("cloudwatch")
    cluster = ctx.unique_name("sim2real-rshealth-")
    cid = {"Name": "ClusterIdentifier", "Value": cluster}
    leader = {"Name": "NodeID", "Value": "Leader"}
    names = {"all": f"{cluster}-HealthStatus-All", "leader": f"{cluster}-HealthStatus-Leader"}
    cw.put_metric_alarm(AlarmName=names["all"], Namespace="AWS/Redshift", MetricName="HealthStatus",
                        Dimensions=[cid], Statistic="Average", Period=300, EvaluationPeriods=1,
                        Threshold=0.5, ComparisonOperator="GreaterThanThreshold", ActionsEnabled=False)
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[names["all"]]))
    cw.put_metric_alarm(AlarmName=names["leader"], Namespace="AWS/Redshift",
                        MetricName="HealthStatus", Dimensions=[cid, leader], Statistic="Average",
                        Period=1800, EvaluationPeriods=1, Threshold=1.0,
                        ComparisonOperator="LessThanThreshold", ActionsEnabled=False)
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[names["leader"]]))
    # Forcing state makes the two alarms differ (ALARM vs INSUFFICIENT_DATA) without an evaluation.
    cw.set_alarm_state(AlarmName=names["all"], StateValue="ALARM", StateReason="sim2real: forced")

    def cli(dims: list[dict], field: str) -> str:
        argv = ["aws", "cloudwatch", "describe-alarms-for-metric", "--region", ctx.region,
                "--namespace", "AWS/Redshift", "--metric-name", "HealthStatus", "--dimensions",
                *[f"Name={d['Name']},Value={d['Value']}" for d in dims],
                "--query", f"MetricAlarms[0].{field}", "--output", "text"]
        out = subprocess.run(argv, env=ctx.subprocess_env(), capture_output=True, text=True,
                             timeout=120)
        assert out.returncode == 0, f"{' '.join(argv[:3])} failed: {out.stderr.strip()!r}"
        return out.stdout.strip()

    def sdk(dims: list[dict]) -> dict:
        found = cw.describe_alarms_for_metric(Namespace="AWS/Redshift", MetricName="HealthStatus",
                                              Dimensions=dims)["MetricAlarms"]
        assert len(found) == 1, f"the SDK lookup for {dims!r} should match one alarm, got {found!r}"
        return found[0]

    fields = ("AlarmName", "StateValue", "ComparisonOperator", "Threshold")
    for key, dims in (("all", [cid]), ("leader", [cid, leader])):
        via_cli = {f: cli(dims, f) for f in fields}
        via_sdk = {f: str(sdk(dims)[f]) for f in fields}
        assert via_cli == via_sdk, f"{key}: the CLI read {via_cli!r}, the SDK read {via_sdk!r}"
    assert cli([cid], "StateValue") == "ALARM", "the cluster-wide alarm should read ALARM"
    assert cli([cid, leader], "StateValue") == "INSUFFICIENT_DATA", (
        "the leader alarm should read INSUFFICIENT_DATA"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
