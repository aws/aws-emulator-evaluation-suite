"""tag-operations-on-a-policy-or-scheduled-action-arn-rejected."""
from __future__ import annotations

import re
import time


from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-operations-on-a-policy-or-scheduled-action-arn-rejected"
GROUP = "validation"
SERVICES = ["application-autoscaling"]

_NS = "dynamodb"
_WRITE = "dynamodb:table:WriteCapacityUnits"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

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
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25})


_TARGET_ARN_PATTERN = r"^arn:.+:application-autoscaling:.+:[0-9]+:scalable-target\/[a-zA-Z0-9-]+$"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _tags_settle(aas, arn: str, want: dict, budget_s: float = 30.0) -> dict:
    """The target's tags, read until they equal ``want`` or the budget ends (tag writes may lag)."""
    deadline = time.monotonic() + budget_s
    while True:
        got = aas.list_tags_for_resource(ResourceARN=arn)["Tags"]
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


def _assert_arn(arn: str, pattern: str, what: str) -> None:
    """``arn`` must match the documented form ``pattern`` for ``what``."""
    assert isinstance(arn, str) and re.fullmatch(pattern, arn), (
        f"the {what} ARN has length {len(arn) if isinstance(arn, str) else None} and does not take "
        f"the documented form {pattern!r}")


def _pattern_message(arn: str) -> str:
    return (f"1 validation error detected: Value '{arn}' at 'resourceARN' failed to satisfy "
            f"constraint: Member must satisfy regular expression pattern: {_TARGET_ARN_PATTERN}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Tags belong to scalable targets only: TagResource, ListTagsForResource and UntagResource
    refuse a scaling policy's or a scheduled action's ARN, while the target's own ARN takes tags.

    Reference: https://docs.aws.amazon.com/autoscaling/application/userguide/resource-tagging-support.html
    """
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")
    table = ctx.unique_name("sim2real-tagarn-")
    rid = f"table/{table}"
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    target_arn = aas.register_scalable_target(
        ServiceNamespace=_NS, ResourceId=rid, ScalableDimension=_WRITE, MinCapacity=1, MaxCapacity=4,
        Tags={"owner": "capacity-team"})["ScalableTargetARN"]
    ctx.on_cleanup(_teardown(lambda: aas.deregister_scalable_target(
        ServiceNamespace=_NS, ResourceId=rid, ScalableDimension=_WRITE), "ObjectNotFoundException"))
    scope = f"{re.escape(ctx.region)}:{re.escape(ctx.account)}"
    _assert_arn(target_arn, rf"arn:aws:application-autoscaling:{scope}:scalable-target/[0-9a-zA-Z]+",
                "scalable target")

    policy = ctx.unique_name("sim2real-tagarn-pol-")
    policy_arn = aas.put_scaling_policy(
        PolicyName=policy, ServiceNamespace=_NS, ResourceId=rid, ScalableDimension=_WRITE,
        PolicyType="TargetTrackingScaling",
        TargetTrackingScalingPolicyConfiguration={
            "TargetValue": 50.0,
            "PredefinedMetricSpecification": {"PredefinedMetricType": "DynamoDBWriteCapacityUtilization"},
        })["PolicyARN"]
    ctx.on_cleanup(_teardown(lambda: aas.delete_scaling_policy(
        PolicyName=policy, ServiceNamespace=_NS, ResourceId=rid, ScalableDimension=_WRITE),
        "ObjectNotFoundException"))
    _assert_arn(policy_arn, rf"arn:aws:autoscaling:{scope}:scalingPolicy:[0-9a-f-]{{36}}:"
                rf"resource/{_NS}/{re.escape(rid)}:policyName/{re.escape(policy)}", "scaling policy")

    action = ctx.unique_name("sim2real-tagarn-sa-")
    aas.put_scheduled_action(
        ServiceNamespace=_NS, ResourceId=rid, ScalableDimension=_WRITE, ScheduledActionName=action,
        Schedule="at(2099-03-01T08:00:00)", ScalableTargetAction={"MinCapacity": 1, "MaxCapacity": 2})
    ctx.on_cleanup(_teardown(lambda: aas.delete_scheduled_action(
        ServiceNamespace=_NS, ResourceId=rid, ScalableDimension=_WRITE, ScheduledActionName=action),
        "ObjectNotFoundException"))
    listed = []
    deadline = time.monotonic() + 60
    while not listed and time.monotonic() < deadline:  # a new action can take a moment to list
        listed = aas.describe_scheduled_actions(
            ServiceNamespace=_NS, ResourceId=rid, ScalableDimension=_WRITE,
            ScheduledActionNames=[action])["ScheduledActions"]
        if not listed:
            time.sleep(2)
    assert len(listed) == 1, f"the scheduled action just put lists {len(listed)} times"
    action_arn = listed[0]["ScheduledActionARN"]
    _assert_arn(action_arn, rf"arn:aws:autoscaling:{scope}:scheduledAction:[0-9a-f-]{{36}}:"
                rf"resource/{_NS}/{re.escape(rid)}:scheduledActionName/{re.escape(action)}",
                "scheduled action")
    assert len({target_arn, policy_arn, action_arn}) == 3, (
        "the scalable target, scaling policy and scheduled action do not carry three distinct ARNs")

    for kind, arn in (("scaling policy", policy_arn), ("scheduled action", action_arn)):
        calls = {
            "TagResource": lambda a=arn: aas.tag_resource(ResourceARN=a, Tags={"stage": "beta"}),
            "ListTagsForResource": lambda a=arn: aas.list_tags_for_resource(ResourceARN=a),
            "UntagResource": lambda a=arn: aas.untag_resource(ResourceARN=a, TagKeys=["owner"]),
        }
        for op, call in calls.items():
            code, message = _refusal(call)
            assert code == "ValidationException", f"{op} on a {kind} ARN was refused with {code!r}"
            assert message == _pattern_message(arn), (
                f"{op} on a {kind} ARN was refused with message {message!r}")

    tags_now = _tags_settle(aas, target_arn, {"owner": "capacity-team"})
    assert tags_now == {"owner": "capacity-team"}, (
        f"after the refused calls the target carries tags {tags_now!r}")

    aas.tag_resource(ResourceARN=target_arn, Tags={"stage": "beta"})
    aas.untag_resource(ResourceARN=target_arn, TagKeys=["owner"])
    tags_after = _tags_settle(aas, target_arn, {"stage": "beta"})
    assert tags_after == {"stage": "beta"}, (
        f"tagging and untagging the target's own ARN leaves tags {tags_after!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
