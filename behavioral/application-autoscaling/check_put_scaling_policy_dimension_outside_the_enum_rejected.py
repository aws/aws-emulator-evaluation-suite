"""put-scaling-policy-dimension-outside-the-enum-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-scaling-policy-dimension-outside-the-enum-rejected"
GROUP = "validation"
SERVICES = ["application-autoscaling"]

_LEGAL = "dynamodb:table:ReadCapacityUnits"
_OFF_ENUM = "dynamodb:table:ReadCapacityUnit"
# Every value the ScalableDimension enumeration defines; the refusal's value set holds them all.
_MODEL_DIMENSIONS = frozenset({
    "ecs:service:DesiredCount", "ec2:spot-fleet-request:TargetCapacity",
    "elasticmapreduce:instancegroup:InstanceCount", "appstream:fleet:DesiredCapacity",
    "dynamodb:table:ReadCapacityUnits", "dynamodb:table:WriteCapacityUnits",
    "dynamodb:index:ReadCapacityUnits", "dynamodb:index:WriteCapacityUnits",
    "rds:cluster:ReadReplicaCount", "sagemaker:variant:DesiredInstanceCount",
    "custom-resource:ResourceType:Property",
    "comprehend:document-classifier-endpoint:DesiredInferenceUnits",
    "comprehend:entity-recognizer-endpoint:DesiredInferenceUnits",
    "lambda:function:ProvisionedConcurrency", "cassandra:table:ReadCapacityUnits",
    "cassandra:table:WriteCapacityUnits", "kafka:broker-storage:VolumeSize",
    "elasticache:cache-cluster:Nodes", "elasticache:replication-group:NodeGroups",
    "elasticache:replication-group:Replicas", "neptune:cluster:ReadReplicaCount",
    "sagemaker:variant:DesiredProvisionedConcurrency",
    "sagemaker:inference-component:DesiredCopyCount",
    "workspaces:workspacespool:DesiredUserSessions",
})


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; raises itself if the call succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted where a refusal was expected: {answer!r}")


def _gone_ok(undo, *missing_codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise
    return run_undo


def _drop_table(ddb, name):
    ddb.delete_table(TableName=name)


def _assert_alarm_shape(ctx, alarm, resource_id):
    """A target tracking alarm is named TargetTracking-<ResourceId>-<kind>-<uuid> under its ARN."""
    name = alarm["AlarmName"]
    assert len(name) <= 255 and re.fullmatch(
        rf"TargetTracking-{re.escape(resource_id)}-[A-Za-z]+-"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", name), (
        f"the alarm name {name!r} is not of the target tracking form for {resource_id!r}")
    assert re.fullmatch(rf"arn:[^:]+:cloudwatch:{re.escape(ctx.region)}:{ctx.account}:alarm:"
                        rf"{re.escape(name)}", alarm["AlarmARN"]), (
        f"the AlarmARN of {name!r} is not the CloudWatch alarm ARN of that name")


def _policy_names(aas, resource_id):
    pages = aas.get_paginator("describe_scaling_policies").paginate(
        ServiceNamespace="dynamodb", ResourceId=resource_id)
    return sorted(p["PolicyName"] for page in pages for p in page["ScalingPolicies"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutScalingPolicy refuses a ScalableDimension outside its enumeration with a validation error
    and stores nothing, while the listed dimension one letter away is accepted for the same target.
    """
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")
    cw = ctx.client("cloudwatch")
    table = ctx.unique_name("sim2real-aas-dimenum-")
    resource_id = f"table/{table}"

    ddb.create_table(
        TableName=table, BillingMode="PROVISIONED",
        AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}],
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_ok(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    aas.register_scalable_target(ServiceNamespace="dynamodb", ResourceId=resource_id,
                                 ScalableDimension=_LEGAL, MinCapacity=1, MaxCapacity=3)
    ctx.on_cleanup(_gone_ok(lambda: aas.deregister_scalable_target(
        ServiceNamespace="dynamodb", ResourceId=resource_id, ScalableDimension=_LEGAL),
        "ObjectNotFoundException"))

    refused_name = ctx.unique_name("sim2real-aas-offenum-")
    legal_name = ctx.unique_name("sim2real-aas-onenum-")
    tracking = {"TargetValue": 60.0, "PredefinedMetricSpecification": {
        "PredefinedMetricType": "DynamoDBReadCapacityUtilization"}}

    code, message = _refusal(lambda: aas.put_scaling_policy(
        PolicyName=refused_name, ServiceNamespace="dynamodb", ResourceId=resource_id,
        ScalableDimension=_OFF_ENUM, PolicyType="TargetTrackingScaling",
        TargetTrackingScalingPolicyConfiguration=tracking))
    assert code == "ValidationException", (
        f"an off-enum ScalableDimension was refused as {code!r}: {message!r}")
    head = (f"1 validation error detected: Value '{_OFF_ENUM}' at 'scalableDimension' failed "
            f"to satisfy constraint: Member must satisfy enum value set: [")
    # The order of the value set is undocumented: only the text around it is exact, and the
    # values between the brackets are graded as a set of dimension strings.
    values = message[len(head):-1]
    assert message == f"{head}{values}]", (
        f"the off-enum refusal reads {message!r}, expected {head!r} + <value set> + ']'")
    listed = set(values.split(", "))
    odd = sorted(v for v in listed if not re.fullmatch(r"[a-z0-9-]+:[A-Za-z0-9-]+:[A-Za-z]+", v))
    assert not odd, f"the refusal's value set holds entries of no dimension form: {odd!r}"
    assert _OFF_ENUM not in listed, f"the refusal's value set lists the refused {_OFF_ENUM!r}"
    missing = sorted(_MODEL_DIMENSIONS - listed)
    assert not missing, f"the refusal's value set omits the defined dimensions {missing!r}"
    stored = _policy_names(aas, resource_id)
    assert stored == [], f"the refused request left policies on the target: {stored!r}"

    alarms = aas.put_scaling_policy(
        PolicyName=legal_name, ServiceNamespace="dynamodb", ResourceId=resource_id,
        ScalableDimension=_LEGAL, PolicyType="TargetTrackingScaling",
        TargetTrackingScalingPolicyConfiguration=tracking)["Alarms"]
    names = [a["AlarmName"] for a in alarms]
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=names))
    ctx.on_cleanup(_gone_ok(lambda: aas.delete_scaling_policy(
        PolicyName=legal_name, ServiceNamespace="dynamodb", ResourceId=resource_id,
        ScalableDimension=_LEGAL), "ObjectNotFoundException"))
    assert alarms, "the accepted target tracking policy reported no alarms"
    for alarm in alarms:
        _assert_alarm_shape(ctx, alarm, resource_id)
    deadline = time.monotonic() + 60
    stored = _policy_names(aas, resource_id)
    while stored != [legal_name]:
        if time.monotonic() > deadline:
            raise AssertionError(f"after the legal put the target holds {stored!r}")
        time.sleep(2)
        stored = _policy_names(aas, resource_id)

    deadline = time.monotonic() + 60
    while True:
        found = {a["AlarmName"] for a in cw.describe_alarms(AlarmNames=names)["MetricAlarms"]}
        if found == set(names) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert found == set(names), (
        f"CloudWatch holds {sorted(found)!r} of the accepted policy's alarms {sorted(names)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
