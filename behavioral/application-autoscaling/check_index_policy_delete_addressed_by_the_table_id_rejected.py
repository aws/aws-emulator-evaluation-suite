"""index-policy-delete-addressed-by-the-table-id-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "index-policy-delete-addressed-by-the-table-id-rejected"
GROUP = "scaling-policies"
SERVICES = ["application-autoscaling"]

_NS = "dynamodb"
_TABLE_DIM = "dynamodb:table:WriteCapacityUnits"
_INDEX_DIM = "dynamodb:index:WriteCapacityUnits"
_GSI = "by-owner"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(Code, Message) of the ClientError ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, it returned {result!r}")


def _remove_table(ddb, name):
    """Delete the table, waiting out an update that holds it; only not-found means gone."""
    for attempt in range(8):
        try:
            ddb.delete_table(TableName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))


def _settle(read, want, budget_s, what):
    """Poll ``read()`` until it returns ``want``; raise naming ``what`` and the last read."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} read {got!r} after {budget_s:.0f}s, expected {want!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _names(aas, resource_id, dimension):
    pages = aas.get_paginator("describe_scaling_policies").paginate(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=dimension)
    return sorted(p["PolicyName"] for page in pages for p in page["ScalingPolicies"])


def _alarms(cw, names):
    pages = cw.get_paginator("describe_alarms").paginate(AlarmNames=names)
    return sorted(a["AlarmName"] for page in pages for a in page["MetricAlarms"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteScalingPolicy for a GSI's policy sent with the base table's resource id and dimension is
    refused with ObjectNotFoundException and leaves the index policy and its alarms in place.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_DeleteScalingPolicy.html
    """
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")
    cw = ctx.client("cloudwatch")
    left = ctx.time_left()
    wait_s = 240.0 if left is None else max(30.0, min(240.0, left / 3))

    table = ctx.unique_name("sim2real-aas-idxaddr-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                              {"AttributeName": "owner", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": _GSI,
            "KeySchema": [{"AttributeName": "owner", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
            "ProvisionedThroughput": {"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        }],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, table))

    def _statuses():
        t = ddb.describe_table(TableName=table)["Table"]
        return [t["TableStatus"]] + [g["IndexStatus"] for g in t.get("GlobalSecondaryIndexes", [])]

    _settle(_statuses, ["ACTIVE", "ACTIVE"], wait_s, "table and index status")

    table_id = f"table/{table}"
    index_id = f"table/{table}/index/{_GSI}"
    for resource_id, dimension in ((table_id, _TABLE_DIM), (index_id, _INDEX_DIM)):
        aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                     ScalableDimension=dimension, MinCapacity=1, MaxCapacity=3)
        ctx.on_cleanup(_teardown(
            lambda r=resource_id, d=dimension: aas.deregister_scalable_target(
                ServiceNamespace=_NS, ResourceId=r, ScalableDimension=d),
            "ObjectNotFoundException"))

    policy = ctx.unique_name("sim2real-aas-idxw-")
    put = aas.put_scaling_policy(
        PolicyName=policy, ServiceNamespace=_NS, ResourceId=index_id,
        ScalableDimension=_INDEX_DIM, PolicyType="TargetTrackingScaling",
        TargetTrackingScalingPolicyConfiguration={
            "TargetValue": 65.0,
            "PredefinedMetricSpecification": {
                "PredefinedMetricType": "DynamoDBWriteCapacityUtilization"},
        })
    ctx.on_cleanup(_teardown(
        lambda: aas.delete_scaling_policy(PolicyName=policy, ServiceNamespace=_NS,
                                          ResourceId=index_id, ScalableDimension=_INDEX_DIM),
        "ObjectNotFoundException"))
    alarm_names = sorted(a["AlarmName"] for a in put["Alarms"])
    assert alarm_names, "the index policy was stored without any alarms"

    code, message = _refusal(lambda: aas.delete_scaling_policy(
        PolicyName=policy, ServiceNamespace=_NS, ResourceId=table_id,
        ScalableDimension=_TABLE_DIM))
    assert code == "ObjectNotFoundException", (
        f"deleting the index policy by the table id gave {code!r}: {message!r}")
    expected = f"No scaling policy found for service namespace: dynamodb, resource ID: {table_id}, " \
               f"scalable dimension: {_TABLE_DIM}, policy name: {policy}"
    assert message == expected, f"refusal message {message!r}, expected {expected!r}"

    kept = _names(aas, index_id, _INDEX_DIM)
    assert kept == [policy], f"after the refused delete the index lists {kept!r}, expected [{policy!r}]"
    live = _settle(lambda: _alarms(cw, alarm_names), alarm_names, wait_s, "index policy alarms")
    assert live == alarm_names, (
        f"after the refused delete {len(live)} of the {len(alarm_names)} index policy alarms exist")

    aas.delete_scaling_policy(PolicyName=policy, ServiceNamespace=_NS, ResourceId=index_id,
                              ScalableDimension=_INDEX_DIM)
    _settle(lambda: _names(aas, index_id, _INDEX_DIM), [], wait_s, "index policy listing")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
