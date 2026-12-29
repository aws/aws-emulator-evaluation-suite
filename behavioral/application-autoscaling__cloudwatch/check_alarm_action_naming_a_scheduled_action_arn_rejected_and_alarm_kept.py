"""alarm-action-naming-a-scheduled-action-arn-rejected-and-alarm-kept."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alarm-action-naming-a-scheduled-action-arn-rejected-and-alarm-kept"
GROUP = "alarm-actions"
SERVICES = ["application-autoscaling", "cloudwatch"]

_NS = "dynamodb"
_DIM = "dynamodb:table:ReadCapacityUnits"
_METRIC_NS = "Sim2Real/ScheduledActionAlarm"
_ALLOWED = ("scalingPolicy:policy-id:autoScalingGroupName/group-friendly-name:"
            "policyName/policy-friendly-name")


def _gone_ok(undo, code):
    """Run ``undo``; only ``code`` is read as the resource already being gone."""
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return call


def _refusal(fn):
    """The error code and message ``fn`` is answered with; success is a failure of the check."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the request was accepted where a refusal was expected")


def _table(ctx, ddb):
    """A provisioned table at one unit each way, deleted and waited out in cleanup."""
    name = ctx.unique_name("sim2real-behav-aas-saa-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}])

    def remove():
        ddb.delete_table(TableName=name)
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25})
    ctx.on_cleanup(_gone_ok(remove, "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25})
    return name


def _settle(read, ok, *, budget_s, what):
    """Re-read every 2 s until ``ok`` holds; past the budget, fail with the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _stored_actions(cw, name):
    return [a["AlarmActions"] for a in
            cw.describe_alarms(AlarmNames=[name], AlarmTypes=["MetricAlarm"])["MetricAlarms"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CloudWatch refuses a metric alarm whose action is a scheduled action's ARN, on create and on
    update, storing nothing new; the scaling policy ARN of the same target is accepted.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricAlarm.html
    """
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")
    cw = ctx.client("cloudwatch")
    resource_id = f"table/{_table(ctx, ddb)}"

    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                 ScalableDimension=_DIM, MinCapacity=1, MaxCapacity=2)
    ctx.on_cleanup(_gone_ok(
        lambda: aas.deregister_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                               ScalableDimension=_DIM),
        "ObjectNotFoundException"))

    policy = ctx.unique_name("sim2real-behav-aas-saa-pol-")
    ctx.on_cleanup(_gone_ok(
        lambda: aas.delete_scaling_policy(ServiceNamespace=_NS, ResourceId=resource_id,
                                          ScalableDimension=_DIM, PolicyName=policy),
        "ObjectNotFoundException"))
    policy_arn = aas.put_scaling_policy(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
        PolicyName=policy, PolicyType="TargetTrackingScaling",
        TargetTrackingScalingPolicyConfiguration={
            "TargetValue": 60.0,
            "PredefinedMetricSpecification": {
                "PredefinedMetricType": "DynamoDBReadCapacityUtilization"}})["PolicyARN"]

    scheduled = ctx.unique_name("sim2real-behav-aas-saa-sched-")
    ctx.on_cleanup(_gone_ok(
        lambda: aas.delete_scheduled_action(ServiceNamespace=_NS, ResourceId=resource_id,
                                            ScalableDimension=_DIM, ScheduledActionName=scheduled),
        "ObjectNotFoundException"))
    aas.put_scheduled_action(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
        ScheduledActionName=scheduled, Schedule="cron(15 3 4 5 ? 2099)",
        ScalableTargetAction={"MinCapacity": 1, "MaxCapacity": 2})
    listed = _settle(
        lambda: aas.describe_scheduled_actions(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
            ScheduledActionNames=[scheduled])["ScheduledActions"],
        lambda got: [a["ScheduledActionName"] for a in got] == [scheduled],
        budget_s=60, what="the scheduled action listed once")
    scheduled_arn = listed[0]["ScheduledActionARN"]
    prefix = f":autoscaling:{ctx.region}:{ctx.account}:"
    assert prefix in scheduled_arn and policy_arn.split(prefix, 1)[1].startswith("scalingPolicy:"), (
        "the scheduled action or policy ARN is not an autoscaling ARN of this Region and account")
    relative = scheduled_arn.split(prefix, 1)[1]
    assert relative.startswith("scheduledAction:"), (
        f"the scheduled action ARN's relative id starts {relative.split(':', 1)[0]!r}")

    def put(name, action):
        cw.put_metric_alarm(
            AlarmName=name, Namespace=_METRIC_NS, MetricName="ReadPressure", Statistic="Average",
            Period=60, EvaluationPeriods=1, Threshold=10.0,
            ComparisonOperator="GreaterThanThreshold", AlarmActions=[action])

    want = ("ValidationError",
            f'The vendor "autoscaling" cannot be used with relative id {relative}. '
            f"Allowed relative IDs must be in the format{_ALLOWED}")

    refused = ctx.unique_name("sim2real-behav-aas-saa-no-")
    ctx.on_cleanup(_gone_ok(lambda: cw.delete_alarms(AlarmNames=[refused]), "ResourceNotFound"))
    got = _refusal(lambda: put(refused, scheduled_arn))
    assert got == want, f"an alarm acting on a scheduled action ARN gave {got!r}, expected {want!r}"
    assert _stored_actions(cw, refused) == [], "the refused alarm was stored anyway"

    kept = ctx.unique_name("sim2real-behav-aas-saa-ok-")
    ctx.on_cleanup(_gone_ok(lambda: cw.delete_alarms(AlarmNames=[kept]), "ResourceNotFound"))
    put(kept, policy_arn)
    _settle(lambda: _stored_actions(cw, kept), lambda got: got == [[policy_arn]], budget_s=60,
            what="the alarm stored with exactly the scaling policy ARN as its action")

    got = _refusal(lambda: put(kept, scheduled_arn))
    assert got == want, f"updating the alarm to the scheduled action ARN gave {got!r}"
    assert _stored_actions(cw, kept) == [[policy_arn]], (
        "the refused update changed the stored alarm's actions")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
