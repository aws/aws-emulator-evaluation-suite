"""composite-alarm-with-a-scaling-policy-action-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'composite-alarm-with-a-scaling-policy-action-rejected'
GROUP = 'alarm-actions'
SERVICES = ['application-autoscaling', 'cloudwatch']

_NS = "dynamodb"
_DIM = "dynamodb:table:WriteCapacityUnits"
_REFUSAL = ("ValidationError", "[Auto Scaling] action type(s) not supported for Composite Alarms")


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


def _composites(cw, name: str) -> list:
    return cw.describe_alarms(AlarmNames=[name], AlarmTypes=["CompositeAlarm"])["CompositeAlarms"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CloudWatch refuses an Application Auto Scaling policy ARN as a composite alarm's action, on
    create and on update, while a metric alarm takes the same ARN and an action-free composite saves.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/alarm-actions.html
    """
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")
    cw = ctx.client("cloudwatch")

    table = ctx.unique_name("sim2real-xsvc-compact-")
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

    member = ctx.unique_name("sim2real-xsvc-member-")
    cw.put_metric_alarm(
        AlarmName=member, Namespace="Sim2Real/CompositeActions", MetricName="Pressure",
        Statistic="Maximum", Period=60, EvaluationPeriods=1, Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold", AlarmActions=[policy_arn],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[member]))
    stored = cw.describe_alarms(AlarmNames=[member], AlarmTypes=["MetricAlarm"])["MetricAlarms"]
    assert [a["AlarmActions"] for a in stored] == [[policy_arn]], (
        f"the metric alarm stores the actions {[a['AlarmActions'] for a in stored]!r}, "
        f"expected exactly the scaling policy ARN"
    )

    composite = ctx.unique_name("sim2real-xsvc-composite-")
    rule = f'ALARM("{member}")'
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[composite]), "ResourceNotFound"))
    got = _refusal(lambda: cw.put_composite_alarm(
        AlarmName=composite, AlarmRule=rule, AlarmActions=[policy_arn],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    assert got == _REFUSAL, f"creating the composite with a scaling action gave {got!r}"
    assert _composites(cw, composite) == [], "the refused composite alarm was stored anyway"

    cw.put_composite_alarm(
        AlarmName=composite, AlarmRule=rule, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    saved = _composites(cw, composite)
    assert [(c["AlarmRule"], c["AlarmActions"]) for c in saved] == [(rule, [])], (
        f"the action-free composite reads back as "
        f"{[(c['AlarmRule'], c['AlarmActions']) for c in saved]!r}"
    )

    got = _refusal(lambda: cw.put_composite_alarm(
        AlarmName=composite, AlarmRule=rule, AlarmActions=[policy_arn],
    ))
    assert got == _REFUSAL, f"updating the composite with a scaling action gave {got!r}"
    kept = _composites(cw, composite)
    assert [c["AlarmActions"] for c in kept] == [[]], (
        f"after the refused update the composite's actions are "
        f"{[c['AlarmActions'] for c in kept]!r}, expected []"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
