"""refused-autoscaling-disable-is-logged-with-its-access-denied-rejected."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refused-autoscaling-disable-is-logged-with-its-access-denied-rejected"
GROUP = "cross-service"
SERVICES = ["application-autoscaling", "cloudtrail", "keyspaces"]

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


def _trail(ct, since, event_name: str, match) -> list:
    """Records of ``event_name`` since ``since`` whose request parameters satisfy ``match``."""
    found = []
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": event_name}],
        StartTime=since)
    for page in pages:
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if match(record.get("requestParameters") or {}):
                found.append(record)
    return found


def _session(ctx, iam, name: str, actions: list) -> tuple:
    """A role in this account that the caller may assume, holding ``actions``; returns its ARN
    and name."""
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]})
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, name))
    iam.put_role_policy(RoleName=name, PolicyName="grants", PolicyDocument=_policy(actions))
    return arn, name


def _session_arn(ctx, creds: dict, role_name: str) -> str:
    """The caller ARN STS reports for ``creds``, required to be a session of ``role_name``."""
    arn = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]
    prefix = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/"
    assert arn.startswith(prefix) and len(arn) > len(prefix), (
        f"the assumed session reports a caller ARN of length {len(arn)} outside its role")
    return arn


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A write auto scaling disable refused for missing application-autoscaling permission is logged
    as an AlterTable AccessDenied with the refusal's message; a permitted twin's disable is logged
    with a DeregisterScalableTarget invokedBy Keyspaces under the twin's own identity.
    """
    ks = ctx.client("keyspaces")
    aas = ctx.client("application-autoscaling")
    cw = ctx.client("cloudwatch")
    ct = ctx.client("cloudtrail")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    since = datetime.now(timezone.utc) - timedelta(minutes=2)
    keyspace = _cql_name(ctx, "sim2real-xsvc-ks-")
    table = _cql_name(ctx, "sim2real-xsvc-tb-")
    resource_id = f"keyspace/{keyspace}/table/{table}"
    label = [{"key": "sim2real", "value": CHECK}]

    ks.create_keyspace(keyspaceName=keyspace, tags=label)
    ctx.on_cleanup(_teardown(lambda: ks.delete_keyspace(keyspaceName=keyspace),
                             "ResourceNotFoundException"))

    write_side = {"autoScalingDisabled": False, "minimumUnits": 1, "maximumUnits": 2,
                  "scalingPolicy": {"targetTrackingScalingPolicyConfiguration": {
                      "targetValue": 55.0}}}

    def create():
        try:
            ks.create_table(
                keyspaceName=keyspace, tableName=table,
                schemaDefinition={"allColumns": [{"name": "sku", "type": "ascii"}],
                                  "partitionKeys": [{"name": "sku"}]},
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

    denied_arn, denied_role = _session(ctx, iam, ctx.unique_name("sim2real-xsvc-ksno-")[:64],
                          ["cassandra:*"])
    allowed_arn, allowed_role = _session(ctx, iam, ctx.unique_name("sim2real-xsvc-ksok-")[:64],
                           ["cassandra:*", "application-autoscaling:*", "cloudwatch:DescribeAlarms",
                            "cloudwatch:DeleteAlarms", "cloudwatch:GetMetricData",
                            "cloudwatch:PutMetricAlarm"])

    _until(ctx, lambda: _table_status(ks, keyspace, table), lambda s: s == "ACTIVE",
           f"table {table} to become ACTIVE")
    def registered():
        return [t["ScalableDimension"] for t in aas.describe_scalable_targets(
            ServiceNamespace=_NS, ResourceIds=[resource_id])["ScalableTargets"]]

    _until(ctx, registered, lambda d: d == [_WD], "the write target to be registered")

    def disable(client):
        return client.update_table(
            keyspaceName=keyspace, tableName=table,
            autoScalingSpecification={"writeCapacityAutoScaling": {"autoScalingDisabled": True}})

    denied_creds = _assume(ctx, sts, denied_arn)
    denied = ctx.client("keyspaces", creds=denied_creds)
    denied_who = _session_arn(ctx, denied_creds, denied_role)
    # control: the denied role's Keyspaces permission is in effect before the refusal is graded
    _once_allowed(lambda: denied.get_table(keyspaceName=keyspace, tableName=table),
                  "AccessDeniedException")
    message = (f"User {denied_who} has no application-autoscaling:DescribeScalableTargets "
               f"permission on table {table} or any of its parents.")
    got = _refusal(lambda: disable(denied))
    assert got == ("AccessDeniedException", message), f"the unpermitted disable gave {got!r}"
    still = registered()
    assert still == [_WD], f"after the refusal the registered dimensions are {still!r}"

    allowed_creds = _assume(ctx, sts, allowed_arn)
    allowed = ctx.client("keyspaces", creds=allowed_creds)
    allowed_who = _session_arn(ctx, allowed_creds, allowed_role)
    _once_allowed(lambda: disable(allowed), "AccessDeniedException")
    _until(ctx, registered, lambda d: d == [], "the write target to be deregistered")

    def ours(params):
        return params.get("keyspaceName") == keyspace and params.get("tableName") == table

    def logged():
        alters = _trail(ct, since, "AlterTable", ours)
        drops = _trail(ct, since, "DeregisterScalableTarget",
                       lambda p: p.get("resourceId") == resource_id)
        return alters, drops

    def settled(found):
        alters, drops = found

        def by(arn):
            return [r for r in alters if (r.get("userIdentity") or {}).get("arn") == arn]

        return (by(denied_who) and any(r.get("errorCode") is None for r in by(allowed_who))
                and any((r.get("userIdentity") or {}).get("arn") == allowed_who for r in drops))

    left = ctx.time_left()
    left = 1500.0 if left is None else left
    deadline = time.monotonic() + max(60.0, min(1200.0, left - 180.0))
    pause = 2.0
    while True:
        found = logged()
        if settled(found):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"CloudTrail logged {len(found[0])} AlterTable and {len(found[1])} "
                "DeregisterScalableTarget event(s) for the table before the deadline")
        # events reach the event history minutes after the call; back off so the polls stay few
        time.sleep(pause)
        pause = min(pause * 2, 30.0)

    alters, drops = found
    refused = {(r.get("eventSource"), r.get("errorCode"), r.get("errorMessage"))
               for r in alters if (r.get("userIdentity") or {}).get("arn") == denied_who}
    assert refused == {("cassandra.amazonaws.com", "AccessDenied", message)}, (
        f"the refused disable is logged as {refused!r}")
    drop_ids = [(r.get("userIdentity") or {}) for r in drops]
    assert all(u.get("arn") == allowed_who for u in drop_ids), (
        f"a deregistration was logged for {len(drop_ids)} identities, not only the permitted one")
    assert all(u.get("invokedBy") == f"cassandra.{ctx.region}.amazonaws.com" for u in drop_ids), (
        f"deregistrations logged with invokedBy {sorted({u.get('invokedBy') for u in drop_ids})!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
