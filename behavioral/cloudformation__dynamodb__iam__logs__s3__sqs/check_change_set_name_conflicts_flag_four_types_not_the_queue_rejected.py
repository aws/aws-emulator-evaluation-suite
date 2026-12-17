"""change-set-name-conflicts-flag-four-types-not-the-queue-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-set-name-conflicts-flag-four-types-not-the-queue-rejected"
GROUP = "change_sets"
SERVICES = ["cloudformation", "dynamodb", "iam", "logs", "s3", "sqs"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


_CHANGE_SET_ID = re.compile(
    r"^arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{12}:changeSet/[^/]+/[0-9a-f-]{36}$")
_STATUS_REASON = re.compile(
    r"^Validation failed with (?P<count>\d+) error\(s\)\. The following validation\(s\) failed: "
    r"\[(?P<names>[^\]]+)\]\. Call DescribeEvents for details\.$")
_CONFLICT = re.compile(r"^Resource of type '(?P<type>[^']+)' with identifier '(?P<id>[^']+)' "
                       r"already exists\.$")
_TRUST = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
    "Action": "sts:AssumeRole"}]})


def _budget(ctx, own_s, floor_s=30.0, margin_s=30.0):
    """A wait bounded by what is left of the check's own budget, never below ``floor_s``."""
    left = ctx.time_left()
    return own_s if left is None else max(floor_s, min(own_s, left - margin_s))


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


def _drop_table(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _drop_bucket(s3, name):
    """Delete an empty bucket the check made (nothing is ever written to it)."""
    s3.delete_bucket(Bucket=name)


def _template(n):
    """Five named resources, one per type, under the names in ``n``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Table": {"Type": "AWS::DynamoDB::Table", "Properties": {
                "TableName": n["table"], "BillingMode": "PAY_PER_REQUEST",
                "AttributeDefinitions": [{"AttributeName": "k", "AttributeType": "S"}],
                "KeySchema": [{"AttributeName": "k", "KeyType": "HASH"}]}},
            "Logs": {"Type": "AWS::Logs::LogGroup", "Properties": {
                "LogGroupName": n["logs"], "RetentionInDays": 1}},
            "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": n["bucket"]}},
            "Queue": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": n["queue"]}},
            "Role": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": n["role"], "AssumeRolePolicyDocument": json.loads(_TRUST)}},
        },
    })


def _names(ctx, label):
    return {k: ctx.unique_name(f"sim2real-xsvc-{label}{k[0]}-")
            for k in ("table", "logs", "bucket", "queue", "role")}


def _change_set(ctx, cf, stack, template):
    """CREATE change set (cleanup first), polled until CREATE_COMPLETE or FAILED; never executed."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, stack, created.get("StackId")))
    resp = cf.create_change_set(
        StackName=stack, ChangeSetName="sim2real-names", ChangeSetType="CREATE",
        TemplateBody=template, Capabilities=["CAPABILITY_NAMED_IAM"],
        Tags=[{"Key": "sim2real", "Value": stack}])
    created["StackId"] = resp["StackId"]
    assert _CHANGE_SET_ID.match(resp["Id"]), f"change set Id has the wrong shape: {resp['Id']!r}"
    deadline = time.monotonic() + _budget(ctx, 240.0)
    while True:
        cs = cf.describe_change_set(ChangeSetName=resp["Id"])
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return resp, cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r}")
        time.sleep(2)


def _validation(cf, change_set_id):
    """``(logical id, type, name, status, mode, reason)`` of every VALIDATION_ERROR event."""
    events = paginate(cf, "describe_events", "OperationEvents", ChangeSetName=change_set_id)
    return sorted((e.get("LogicalResourceId"), e.get("ResourceType"), e.get("ValidationName"),
                   e.get("ValidationStatus"), e.get("ValidationFailureMode"),
                   e.get("ValidationStatusReason"))
                  for e in events if e.get("EventType") == "VALIDATION_ERROR")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CREATE change set naming an existing table, log group, bucket, queue and role fails early
    validation in one pass with NAME_CONFLICT_VALIDATION for all but the queue, whose create by name
    is idempotent, so it is no conflict; the same template under free names clears validation.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/validate-stack-deployments.html
    """
    cf = ctx.client("cloudformation")
    ddb, logs, s3 = ctx.client("dynamodb"), ctx.client("logs"), ctx.client("s3")
    sqs, iam = ctx.client("sqs"), ctx.client("iam")
    taken = _names(ctx, "nc")
    tag = [{"Key": "sim2real", "Value": taken["table"]}]

    ddb.create_table(TableName=taken["table"], BillingMode="PAY_PER_REQUEST",
                     AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}], Tags=tag)
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, taken["table"]), "ResourceNotFoundException"))
    logs.create_log_group(logGroupName=taken["logs"], tags={"sim2real": taken["logs"]})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=taken["logs"]),
                             "ResourceNotFoundException"))
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=taken["bucket"], **where)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, taken["bucket"]), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=taken["bucket"], Tagging={"TagSet": tag})
    queue_url = sqs.create_queue(QueueName=taken["queue"], tags={"sim2real": taken["queue"]})[
        "QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert queue_url.rsplit("/", 1)[-1] == taken["queue"], f"QueueUrl {queue_url!r}"
    role_arn = iam.create_role(RoleName=taken["role"], AssumeRolePolicyDocument=_TRUST,
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=taken["role"]), "NoSuchEntity"))
    assert re.match(rf"^arn:aws[a-z-]*:iam::\d{{12}}:role/{taken['role']}$", role_arn), (
        f"role ARN has the wrong shape: {role_arn!r}")
    ddb.get_waiter("table_exists").wait(TableName=taken["table"],
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    resp, cs = _change_set(ctx, cf, ctx.unique_name("sim2real-xsvc-ncs-"), _template(taken))
    assert (cs["Status"], cs["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"the change set must fail validation: {(cs['Status'], cs['ExecutionStatus'])!r}")
    m = _STATUS_REASON.match(cs.get("StatusReason") or "")
    want_reason = ("4", "AWS::EarlyValidation::ResourceExistenceCheck")
    assert m and (m["count"], m["names"]) == want_reason, (
        f"StatusReason names the failed validations: {cs.get('StatusReason')!r}")
    rows = _validation(cf, resp["Id"])
    graded = []
    for logical_id, type_name, name, status, mode, reason in rows:
        m = _CONFLICT.match(reason or "")
        graded.append((logical_id, type_name, name, status, mode,
                       (m["type"], m["id"]) if m else reason))
    physical = {"Table": taken["table"], "Logs": taken["logs"], "Bucket": taken["bucket"],
                "Role": taken["role"]}
    types = {"Table": "AWS::DynamoDB::Table", "Logs": "AWS::Logs::LogGroup",
             "Bucket": "AWS::S3::Bucket", "Role": "AWS::IAM::Role"}
    want = sorted((lid, types[lid], "NAME_CONFLICT_VALIDATION", "FAILED", "FAIL",
                   (types[lid], physical[lid])) for lid in physical)
    assert graded == want, f"validation rows {graded!r}, expected {want!r}"
    status = cf.describe_stacks(StackName=resp["StackId"])["Stacks"][0]["StackStatus"]
    assert status == "REVIEW_IN_PROGRESS", f"the stack must stay in review: {status!r}"

    # The pre-existing resources are untouched, read through their own services.
    assert ddb.describe_table(TableName=taken["table"])["Table"]["TableStatus"] == "ACTIVE"
    groups = logs.describe_log_groups(logGroupNamePrefix=taken["logs"])["logGroups"]
    assert [g["logGroupName"] for g in groups] == [taken["logs"]], f"log groups {groups!r}"
    assert s3.get_bucket_tagging(Bucket=taken["bucket"])["TagSet"] == tag, "bucket tags changed"
    assert sqs.get_queue_url(QueueName=taken["queue"])["QueueUrl"] == queue_url, "queue URL"
    assert iam.get_role(RoleName=taken["role"])["Role"]["Arn"] == role_arn, "role ARN changed"

    # Control: the identical template under names nobody holds clears validation.
    free = _names(ctx, "nf")
    resp, cs = _change_set(ctx, cf, ctx.unique_name("sim2real-xsvc-nfs-"), _template(free))
    assert (cs["Status"], cs["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"free names must clear validation: {(cs['Status'], cs.get('StatusReason'))!r}")
    assert _validation(cf, resp["Id"]) == [], "free names raised validation rows"
    planned = sorted((c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"])
                     for c in cs["Changes"])
    assert planned == [(k, "Add") for k in ("Bucket", "Logs", "Queue", "Role", "Table")], planned

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
