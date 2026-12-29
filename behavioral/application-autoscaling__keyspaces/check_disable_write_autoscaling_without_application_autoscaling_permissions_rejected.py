"""disable-write-autoscaling-without-application-autoscaling-permissions-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disable-write-autoscaling-without-application-autoscaling-permissions-rejected"
GROUP = "cross-service"
SERVICES = ["application-autoscaling", "keyspaces"]

_NS = "cassandra"
_RD = "cassandra:table:ReadCapacityUnits"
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
    """A principal allowed every Keyspaces action but no application-autoscaling action is refused
    when it turns off a table's write auto scaling, and the target stays; once granted those and the
    CloudWatch alarm actions, the same call deregisters the write target.

    Reference: https://docs.aws.amazon.com/keyspaces/latest/devguide/autoscaling.permissions.html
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

    side = {"autoScalingDisabled": False, "minimumUnits": 1, "maximumUnits": 2,
            "scalingPolicy": {"targetTrackingScalingPolicyConfiguration": {"targetValue": 70.0}}}

    def create():
        try:
            ks.create_table(
                keyspaceName=keyspace, tableName=table,
                schemaDefinition={"allColumns": [{"name": "pk", "type": "text"}],
                                  "partitionKeys": [{"name": "pk"}]},
                capacitySpecification={"throughputMode": "PROVISIONED",
                                       "readCapacityUnits": 1, "writeCapacityUnits": 1},
                autoScalingSpecification={"writeCapacityAutoScaling": side,
                                          "readCapacityAutoScaling": side},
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
    for dim in (_RD, _WD):
        ctx.on_cleanup(_teardown(
            lambda d=dim: aas.deregister_scalable_target(
                ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=d),
            "ObjectNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-ksop-")[:64]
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

    def targets():
        return {t["ScalableDimension"]: (t["MinCapacity"], t["MaxCapacity"])
                for t in aas.describe_scalable_targets(
                    ServiceNamespace=_NS, ResourceIds=[resource_id])["ScalableTargets"]}

    _until(ctx, targets, lambda t: t == {_RD: (1, 2), _WD: (1, 2)},
           "both dimensions to be registered")

    creds = _assume(ctx, sts, role_arn)
    as_role = ctx.client("keyspaces", creds=creds)
    caller = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]
    assert caller.startswith(f"arn:aws:sts::{ctx.account}:assumed-role/{role}/"), (
        f"the session identity has an unexpected shape: {caller.split(':')[-1][:40]!r}")

    # control: the role's Keyspaces permission is in effect before the refusal is graded
    seen = _once_allowed(lambda: as_role.get_table(keyspaceName=keyspace, tableName=table),
                         "AccessDeniedException")
    assert seen["status"] == "ACTIVE", f"the role reads table status {seen['status']!r}"

    def disable_write():
        return as_role.update_table(
            keyspaceName=keyspace, tableName=table,
            autoScalingSpecification={"writeCapacityAutoScaling": {"autoScalingDisabled": True}})

    got = _refusal(disable_write)
    want = ("AccessDeniedException",
            f"User {caller} has no application-autoscaling:DescribeScalableTargets "
            f"permission on table {table} or any of its parents.")
    assert got == want, f"disabling write auto scaling without permission gave {got!r}"

    after = targets()
    assert after == {_RD: (1, 2), _WD: (1, 2)}, f"targets after the refusal are {after!r}"
    write_side = _settings(ks, keyspace, table)["writeCapacityAutoScaling"]
    assert write_side.get("autoScalingDisabled") is False, f"write settings are {write_side!r}"

    iam.put_role_policy(RoleName=role, PolicyName="autoscaling",
                        PolicyDocument=_policy(["application-autoscaling:*",
                                                "cloudwatch:DescribeAlarms",
                                                "cloudwatch:DeleteAlarms",
                                                "cloudwatch:GetMetricData",
                                                "cloudwatch:PutMetricAlarm"]))
    _once_allowed(disable_write, "AccessDeniedException")
    _until(ctx, lambda: _table_status(ks, keyspace, table), lambda s: s == "ACTIVE",
           f"table {table} to be ACTIVE after the update")
    left = _until(ctx, targets, lambda t: _WD not in t, "the write target to be deregistered")
    assert left == {_RD: (1, 2)}, f"targets after the granted update are {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
