"""alarm-with-unknown-comparison-operator-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "alarm-with-unknown-comparison-operator-rejected"
GROUP = "alarm-validation"
SERVICES = ["cloudwatch"]


#: The real Smithy enum (botocore does not validate it client-side, so the server decides),
#: in the order PutMetricAlarm's ValidationError message lists them.
_OPERATORS = (
    "GreaterThanUpperThreshold", "LessThanLowerThreshold", "GreaterThanThreshold",
    "LessThanThreshold", "LessThanOrEqualToThreshold", "LessThanLowerOrGreaterThanUpperThreshold",
    "GreaterThanOrEqualToThreshold",
)


@tags("axis:rejection", "cap:c1", "concern:metrics", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutMetricAlarm rejects a ComparisonOperator outside the enum with the exact
    ValidationError message and stores nothing; the same request with a real enum
    value is accepted and describes with that operator.
    """
    cw = ctx.client("cloudwatch")
    cluster = ctx.unique_name("sim2real-rshealth-")
    name = f"{cluster}-HealthStatus-All"
    base = dict(
        AlarmName=name, Namespace="AWS/Redshift", MetricName="HealthStatus",
        Dimensions=[{"Name": "ClusterIdentifier", "Value": cluster}], Statistic="Average",
        Period=300, EvaluationPeriods=1, DatapointsToAlarm=1, Threshold=0.5, ActionsEnabled=False,
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[name]))

    got = _error(lambda: cw.put_metric_alarm(**base, ComparisonOperator="GreaterThan"))
    assert got == ("ValidationError", (
        "1 validation error detected: Value 'GreaterThan' at 'comparisonOperator' failed to satisfy "
        f"constraint: Member must satisfy enum value set: [{', '.join(_OPERATORS)}]"
    )), got
    stored = cw.describe_alarms(AlarmNames=[name])["MetricAlarms"]
    assert stored == [], f"the rejected PutMetricAlarm must store nothing, found {stored!r}"

    cw.put_metric_alarm(**base, ComparisonOperator="LessThanThreshold")
    stored = cw.describe_alarms(AlarmNames=[name])["MetricAlarms"]
    assert [a["ComparisonOperator"] for a in stored] == ["LessThanThreshold"], (
        f"the control alarm should store LessThanThreshold, got {stored!r}"
    )


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
