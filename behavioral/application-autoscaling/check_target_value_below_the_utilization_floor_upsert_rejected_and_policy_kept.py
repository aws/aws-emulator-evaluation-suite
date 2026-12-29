"""target-value-below-the-utilization-floor-upsert-rejected-and-policy-kept."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "target-value-below-the-utilization-floor-upsert-rejected-and-policy-kept"
GROUP = "scaling-policies"
SERVICES = ["application-autoscaling"]

_NS = "dynamodb"
_DIM = "dynamodb:table:WriteCapacityUnits"
_METRIC = "DynamoDBWriteCapacityUtilization"


def _gone_ok(fn, *codes):
    """Teardown callable: ``codes`` mean the thing is already gone, anything else raises."""
    def go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return go


def _refusal_of(fn):
    """(code, message) of the refusal ``fn`` gets; acceptance fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {reply!r}")


def _settled(read, ok, *, budget_s, what):
    """Poll ``read`` until ``ok`` holds; raise naming the last read once the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _table(ctx, ddb):
    name = ctx.unique_name("sim2real-behav-aas-tvf-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_ok(lambda: _drop(ddb, name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25})
    return name


def _drop(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25})


def _config(target):
    return {"TargetValue": target,
            "PredefinedMetricSpecification": {"PredefinedMetricType": _METRIC}}


def _stored(aas, resource_id, name):
    return [p["TargetTrackingScalingPolicyConfiguration"] for p in aas.describe_scaling_policies(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
        PolicyNames=[name])["ScalingPolicies"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DynamoDB target tracking upsert with TargetValue 9.9, just under the utilization floor, is
    refused and leaves the stored policy as it was; the floor value 10 itself is accepted.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_TargetTrackingScalingPolicyConfiguration.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/AutoScaling.html
    """
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")
    table = _table(ctx, ddb)
    resource_id = f"table/{table}"

    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                 ScalableDimension=_DIM, MinCapacity=1, MaxCapacity=3)
    ctx.on_cleanup(_gone_ok(
        lambda: aas.deregister_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                               ScalableDimension=_DIM),
        "ObjectNotFoundException"))

    name = ctx.unique_name("sim2real-behav-aas-tvf-pol-")
    ctx.on_cleanup(_gone_ok(
        lambda: aas.delete_scaling_policy(ServiceNamespace=_NS, ResourceId=resource_id,
                                          ScalableDimension=_DIM, PolicyName=name),
        "ObjectNotFoundException"))
    aas.put_scaling_policy(ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
                           PolicyName=name, PolicyType="TargetTrackingScaling",
                           TargetTrackingScalingPolicyConfiguration=_config(10.0))
    _settled(lambda: _stored(aas, resource_id, name), lambda got: got == [_config(10.0)],
             budget_s=60, what="the policy at TargetValue 10 read back as put")

    code, message = _refusal_of(lambda: aas.put_scaling_policy(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
        PolicyName=name, PolicyType="TargetTrackingScaling",
        TargetTrackingScalingPolicyConfiguration=_config(9.9)))
    assert (code, message) == (
        "ValidationException",
        f"For predefined metric type {_METRIC}, target value must be between '10.0' and '90.0', "
        f"but was '9.9'."), f"TargetValue 9.9 answered {code!r}: {message!r}"

    kept = _stored(aas, resource_id, name)
    assert kept == [_config(10.0)], (
        f"after the refused upsert the policy reads back {kept!r}, expected {[_config(10.0)]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
