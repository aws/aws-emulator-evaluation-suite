"""table-autoscaling-settings-read-without-application-autoscaling-describe-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "table-autoscaling-settings-read-without-application-autoscaling-describe-rejected"
GROUP = "cross-service"
SERVICES = ["application-autoscaling", "keyspaces"]

_NS = "cassandra"
_WD = "cassandra:table:WriteCapacityUnits"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cql_name(ctx, prefix: str) -> str:
    """Keyspaces names take letters, digits and underscores only."""
    return ctx.unique_name(prefix).replace("-", "_")[:48]


def _until(ctx, read, done, what: str, budget_s: float = 300.0):
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(budget_s, left - 120.0))
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {last!r}")
        time.sleep(2.0)


def _table_status(ks, keyspace: str, table: str):
    try:
        return ks.get_table(keyspaceName=keyspace, tableName=table)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_table(ctx, ks, keyspace: str, table: str) -> None:
    try:
        ks.delete_table(keyspaceName=keyspace, tableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(ctx, lambda: _table_status(ks, keyspace, table), lambda s: s is None,
           f"table {table} to be deleted")


def _drop_alarms(cw, prefix: str) -> None:
    names = [a["AlarmName"] for page in cw.get_paginator("describe_alarms").paginate(
        AlarmNamePrefix=prefix) for a in page["MetricAlarms"]]
    if names:
        cw.delete_alarms(AlarmNames=names)


def _settings(ks, keyspace: str, table: str) -> dict:
    return ks.get_table_auto_scaling_settings(
        keyspaceName=keyspace, tableName=table)["autoScalingSpecification"]


def _shape(side: dict) -> tuple:
    policy = side.get("scalingPolicy", {}).get("targetTrackingScalingPolicyConfiguration", {})
    return (side.get("autoScalingDisabled"), side.get("minimumUnits"), side.get("maximumUnits"),
            policy.get("targetValue"))




def _drop_role(iam, role: str) -> None:
    try:
        for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=name)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _policy(actions: list, resource: str = "*") -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": actions, "Resource": resource}]})


def _assume(ctx, sts, role_arn: str) -> dict:
    """Session credentials for ``role_arn``; a new role's trust can take a moment to apply."""
    delay = 1.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn,
                                RoleSessionName=ctx.unique_name("sim2real-xsvc-")[:64],
                                DurationSeconds=3600)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _once_allowed(call, code: str):
    """``call()`` retried while the role's new permission is still propagating (``code``)."""
    delay = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")

@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetTableAutoScalingSettings is authorized by application-autoscaling describe actions: a
    principal with every Keyspaces action alone is refused; granted those and DescribeAlarms, it
    reads the table's bounds.

    Reference: https://docs.aws.amazon.com/keyspaces/latest/APIReference/API_GetTableAutoScalingSettings.html
    """
    ks = ctx.client("keyspaces")
    aas = ctx.client("application-autoscaling")
    cw = ctx.client("cloudwatch")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    keyspace = _cql_name(ctx, "sim2real-xsvc-ks-")
    table = _cql_name(ctx, "sim2real-xsvc-tb-")
    resource_id = f"keyspace/{keyspace}/table/{table}"
    label = [{"key": "sim2real", "value": CHECK}]

    ks.create_keyspace(keyspaceName=keyspace, tags=label)
    ctx.on_cleanup(_teardown(lambda: ks.delete_keyspace(keyspaceName=keyspace),
                             "ResourceNotFoundException"))

    write_side = {"autoScalingDisabled": False, "minimumUnits": 1, "maximumUnits": 3,
                  "scalingPolicy": {"targetTrackingScalingPolicyConfiguration": {
                      "targetValue": 40.0}}}

    def create():
        try:
            ks.create_table(
                keyspaceName=keyspace, tableName=table,
                schemaDefinition={"allColumns": [{"name": "doc", "type": "uuid"}],
                                  "partitionKeys": [{"name": "doc"}]},
                capacitySpecification={"throughputMode": "PROVISIONED",
                                       "readCapacityUnits": 1, "writeCapacityUnits": 1},
                autoScalingSpecification={"writeCapacityAutoScaling": write_side},
                tags=label)
            return True
        except ClientError as exc:
            # a keyspace just created can be unknown to CreateTable for a moment
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return False
            raise

    _until(ctx, create, bool, f"keyspace {keyspace} to accept CreateTable", budget_s=90.0)
    ctx.on_cleanup(lambda: _drop_table(ctx, ks, keyspace, table))
    ctx.on_cleanup(lambda: _drop_alarms(cw, f"TargetTracking-{resource_id}-"))
    ctx.on_cleanup(_teardown(
        lambda: aas.deregister_scalable_target(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_WD),
        "ObjectNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-ksrd-")[:64]
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]})
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    iam.put_role_policy(RoleName=role, PolicyName="keyspaces-only",
                        PolicyDocument=_policy(["cassandra:*"]))

    _until(ctx, lambda: _table_status(ks, keyspace, table), lambda s: s == "ACTIVE",
           f"table {table} to become ACTIVE")
    _until(ctx, lambda: _shape(_settings(ks, keyspace, table)["writeCapacityAutoScaling"]),
           lambda s: s == (False, 1, 3, 40.0), "the write settings to be readable")

    creds = _assume(ctx, sts, role_arn)
    as_role = ctx.client("keyspaces", creds=creds)
    caller = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]
    assert caller.startswith(f"arn:aws:sts::{ctx.account}:assumed-role/{role}/"), (
        f"the session identity has an unexpected shape: {caller.split(':')[-1][:40]!r}")

    # control: the role's Keyspaces permission is in effect before the refusal is graded
    seen = _once_allowed(lambda: as_role.get_table(keyspaceName=keyspace, tableName=table),
                         "AccessDeniedException")
    assert seen["capacitySpecification"]["throughputMode"] == "PROVISIONED", (
        f"the role reads capacity {seen['capacitySpecification']!r}")

    def read_settings():
        return as_role.get_table_auto_scaling_settings(keyspaceName=keyspace, tableName=table)

    got = _refusal(read_settings)
    # AWS names the resource "table autoscaling" here, not the table the request named
    want = ("AccessDeniedException",
            f"User {caller} has no application-autoscaling:DescribeScalableTargets "
            "permission on table autoscaling or any of its parents.")
    assert got == want, f"reading auto scaling settings without permission gave {got!r}"

    iam.put_role_policy(RoleName=role, PolicyName="autoscaling-read", PolicyDocument=_policy(
        ["application-autoscaling:DescribeScalableTargets",
         "application-autoscaling:DescribeScalingPolicies", "cloudwatch:DescribeAlarms"]))
    spec = _once_allowed(read_settings, "AccessDeniedException")["autoScalingSpecification"]
    granted = _shape(spec["writeCapacityAutoScaling"])
    assert granted == (False, 1, 3, 40.0), f"the granted read returned write settings {granted!r}"
    assert "readCapacityAutoScaling" in spec, f"the settings carry no read side: {sorted(spec)!r}"
    read_side = spec["readCapacityAutoScaling"]
    assert read_side.get("autoScalingDisabled") is True, (
        f"read auto scaling was never enabled, yet reads {read_side!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
