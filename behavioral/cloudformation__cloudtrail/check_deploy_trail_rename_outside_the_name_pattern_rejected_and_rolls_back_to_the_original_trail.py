"""deploy-trail-rename-outside-the-name-pattern-rejected-and-rolls-back-to-the-original-trail."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-trail-rename-outside-the-name-pattern-rejected-and-rolls-back-to-the-original-trail"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudtrail"]

# ---- CloudFormation helpers ----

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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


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


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the log bucket, the template, then run(). ----

# The TrailName pattern of the AWS::CloudTrail::Trail resource schema.
_NAME_PATTERN = r"(^[a-zA-Z0-9]$)|(^[a-zA-Z0-9]([a-zA-Z0-9\._-])*[a-zA-Z0-9]$)"


def _empty_and_delete_bucket(s3, bucket):
    """Delete every object, then the bucket; NoSuchBucket alone means it is already gone."""
    try:
        keys = [o["Key"] for o in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket)]
        for i in range(0, len(keys), 1000):
            s3.delete_objects(Bucket=bucket, Delete={
                "Objects": [{"Key": k} for k in keys[i:i + 1000]], "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _trail_bucket(ctx, s3, partition, allowed_trails):
    """The check's own bucket, writable by CloudTrail only on behalf of ``allowed_trails``."""
    bucket = ctx.unique_name("sim2real-xsvc-ctbad-")
    kw = {}
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kw)
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    principal = {"Service": "cloudtrail.amazonaws.com"}
    on_behalf = {"aws:SourceArn": allowed_trails}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AclRead", "Effect": "Allow", "Principal": principal,
             "Action": "s3:GetBucketAcl", "Resource": f"arn:{partition}:s3:::{bucket}",
             "Condition": {"StringEquals": on_behalf}},
            {"Sid": "LogWrite", "Effect": "Allow", "Principal": principal,
             "Action": "s3:PutObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{ctx.account}/*",
             "Condition": {"StringEquals": {**on_behalf,
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    }))
    return bucket


def _trail_template(name, bucket):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Trail": {"Type": "AWS::CloudTrail::Trail", "Properties": {
            "TrailName": name,
            "S3BucketName": bucket,
            "IsLogging": False,
            "IsMultiRegionTrail": False,
            "IncludeGlobalServiceEvents": False,
        }}},
        "Outputs": {
            "Name": {"Value": {"Ref": "Trail"}},
            "Arn": {"Value": {"Fn::GetAtt": ["Trail", "Arn"]}},
        },
    })


def _trail_names(ct):
    return {t["Name"] for t in paginate(ct, "list_trails", "Trails")}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack update renaming a trail to a name ending in a dash is refused and rolls back: the
    original trail keeps its name, ARN and physical id, and no trail exists under the new name.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudtrail-trail.html
    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_CreateTrail.html
    """
    cf = ctx.client("cloudformation")
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    first = ctx.unique_name("sim2real-xsvc-ctbad-a-")
    legal = ctx.unique_name("sim2real-xsvc-ctbad-c-")
    illegal = legal + "-"
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    def trail_arn(name):
        return f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{name}"

    bucket = _trail_bucket(ctx, s3, partition, sorted(trail_arn(n) for n in (first, legal)))
    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-ctbad-stack-"),
                            _trail_template(first, bucket))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    before = stack_outputs(cf, stack_id)
    assert before == {"Name": first, "Arn": trail_arn(first)}, f"outputs {before!r}"

    # Exactly one thing broken: the new TrailName ends with a dash, outside the type's pattern.
    cf.update_stack(StackName=stack_id, TemplateBody=_trail_template(illegal, bucket))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"invalid rename ended {status!r}"
    rows = validation_rows(cf, stack_id)
    want = [("Trail", "PROPERTY_VALIDATION", "FAILED", "FAIL",
             f"Property value [{illegal}] does not match pattern: {_NAME_PATTERN}",
             "/Resources/Trail/Properties/TrailName")]
    assert rows == want, f"validation rows {rows!r}, expected {want!r}"
    touched = [e["ResourceStatus"] for e in stack_events(cf, stack_id)
               if e["LogicalResourceId"] == "Trail" and e.get("PhysicalResourceId") != first]
    assert touched == ["CREATE_IN_PROGRESS"], (
        f"events for a trail other than the original: {touched!r}")

    # The rollback left the original trail as it was, and created nothing under the bad name.
    after = stack_outputs(cf, stack_id)
    assert after == before, f"outputs after the rollback {after!r}, expected {before!r}"
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Trail")["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == first, f"physical id after the rollback {physical!r}, expected {first!r}"
    trail = ct.get_trail(Name=first)["Trail"]
    assert (trail["TrailARN"], trail["S3BucketName"]) == (trail_arn(first), bucket), (
        f"original trail after the rollback reads {trail!r}")
    names = until(lambda: _trail_names(ct), lambda n: first in n)
    assert illegal not in names, "a trail with the refused name is listed"

    # Positive control: the identical rename to the legal neighbour name replaces the trail.
    cf.update_stack(StackName=stack_id, TemplateBody=_trail_template(legal, bucket))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"legal rename ended {status!r}"
    renamed = stack_outputs(cf, stack_id)
    assert renamed == {"Name": legal, "Arn": trail_arn(legal)}, f"outputs {renamed!r}"
    trail = ct.get_trail(Name=legal)["Trail"]
    assert (trail["Name"], trail["TrailARN"]) == (legal, trail_arn(legal)), (
        f"renamed trail reads {trail!r}")
    names = until(lambda: _trail_names(ct), lambda n: legal in n and first not in n)
    assert legal in names and first not in names, "listing did not settle after the rename"

    delete_stack(cf, stack_id)
    until_raises(lambda: ct.get_trail(Name=legal))
    unknown = ("TrailNotFoundException", f"Unknown trail: {legal} for the user: {ctx.account}")
    expect_error(lambda: ct.get_trail(Name=legal), *unknown)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
