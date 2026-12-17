"""metric-alarm-naming-a-scaling-policy-in-another-region-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'metric-alarm-naming-a-scaling-policy-in-another-region-rejected'
GROUP = 'alarm-actions'
SERVICES = ['application-autoscaling', 'cloudwatch']

_NS = "dynamodb"
_DIM = "dynamodb:table:WriteCapacityUnits"
def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 20}
    )


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _metric_alarms(cw, name: str) -> list:
    return cw.describe_alarms(AlarmNames=[name], AlarmTypes=["MetricAlarm"])["MetricAlarms"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CloudWatch refuses a metric alarm whose scaling-policy action names another Region and
    stores nothing, while the same alarm naming the policy's own Region is saved.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricAlarm.html
    """
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")
    cw = ctx.client("cloudwatch")

    table = ctx.unique_name("sim2real-xsvc-regact-")
    resource_id = f"table/{table}"
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    aas.register_scalable_target(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
        MinCapacity=1, MaxCapacity=2,
    )
    ctx.on_cleanup(_teardown(
        lambda: aas.deregister_scalable_target(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM),
        "ObjectNotFoundException",
    ))
    policy_name = ctx.unique_name("sim2real-xsvc-tt-")
    policy_arn = aas.put_scaling_policy(
        PolicyName=policy_name, ServiceNamespace=_NS, ResourceId=resource_id,
        ScalableDimension=_DIM, PolicyType="TargetTrackingScaling",
        TargetTrackingScalingPolicyConfiguration={
            "TargetValue": 70.0,
            "PredefinedMetricSpecification": {
                "PredefinedMetricType": "DynamoDBWriteCapacityUtilization"},
        },
    )["PolicyARN"]
    ctx.on_cleanup(_teardown(
        lambda: aas.delete_scaling_policy(
            PolicyName=policy_name, ServiceNamespace=_NS, ResourceId=resource_id,
            ScalableDimension=_DIM),
        "ObjectNotFoundException",
    ))
    own_region = f"arn:aws:autoscaling:{ctx.region}:"
    assert policy_arn.startswith(own_region), (
        f"PolicyARN does not start with {own_region!r}: {policy_arn!r}"
    )
    # Any Region other than the alarm's own serves; these two are only the substitute pair.
    elsewhere = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    foreign_arn = f"arn:aws:autoscaling:{elsewhere}:" + policy_arn[len(own_region):]

    alarm = ctx.unique_name("sim2real-xsvc-regalarm-")
    spec = dict(
        AlarmName=alarm, Namespace="Sim2Real/RegionActions", MetricName="Pressure",
        Statistic="Maximum", Period=60, EvaluationPeriods=1, Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[alarm]), "ResourceNotFound"))
    got = _refusal(lambda: cw.put_metric_alarm(AlarmActions=[foreign_arn], **spec))
    want = ("ValidationError", f"Invalid region {elsewhere} specified. Only {ctx.region} is supported.")
    assert got == want, f"a scaling action in {elsewhere} gave {got!r}, expected {want!r}"
    assert _metric_alarms(cw, alarm) == [], "the refused alarm was stored anyway"

    cw.put_metric_alarm(AlarmActions=[policy_arn], **spec)
    saved = _metric_alarms(cw, alarm)
    assert [a["AlarmActions"] for a in saved] == [[policy_arn]], (
        f"the alarm naming its own Region stores the actions "
        f"{[a['AlarmActions'] for a in saved]!r}, expected exactly the policy ARN"
    )

    got = _refusal(lambda: cw.put_metric_alarm(AlarmActions=[foreign_arn], **spec))
    assert got == want, f"updating the alarm to a scaling action in {elsewhere} gave {got!r}"
    kept = _metric_alarms(cw, alarm)
    assert [a["AlarmActions"] for a in kept] == [[policy_arn]], (
        f"after the refused update the alarm's actions are {[a['AlarmActions'] for a in kept]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
