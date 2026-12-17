"""deploy-trail-name-change-replaces-the-trail-and-deletes-the-old-one."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-trail-name-change-replaces-the-trail-and-deletes-the-old-one"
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


def _drop_bucket(s3, bucket):
    """Empty the log bucket, then delete it; only NoSuchBucket means it is already gone."""
    try:
        keys = [o["Key"] for o in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket)]
        for i in range(0, len(keys), 1000):
            s3.delete_objects(Bucket=bucket, Delete={
                "Objects": [{"Key": k} for k in keys[i:i + 1000]], "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _log_bucket(ctx, s3, partition, trail_arns):
    """A bucket of the check's own that CloudTrail may write to for exactly ``trail_arns``."""
    bucket = ctx.unique_name("sim2real-xsvc-ctrepl-")
    kw = {}
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kw)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    source = {"aws:SourceArn": trail_arns}
    service = {"Service": "cloudtrail.amazonaws.com"}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "TrailAclCheck", "Effect": "Allow", "Principal": service,
             "Action": "s3:GetBucketAcl", "Resource": f"arn:{partition}:s3:::{bucket}",
             "Condition": {"StringEquals": source}},
            {"Sid": "TrailWrite", "Effect": "Allow", "Principal": service,
             "Action": "s3:PutObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{ctx.account}/*",
             "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control",
                                            **source}}},
        ],
    }))
    return bucket


def _template(trail_name, bucket):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Trail": {"Type": "AWS::CloudTrail::Trail", "Properties": {
            "TrailName": trail_name,
            "S3BucketName": bucket,
            "IsLogging": False,
            "IsMultiRegionTrail": False,
            "IncludeGlobalServiceEvents": False,
        }}},
        "Outputs": {
            "TrailRef": {"Value": {"Ref": "Trail"}},
            "TrailArn": {"Value": {"Fn::GetAtt": ["Trail", "Arn"]}},
        },
    })


def _listed_arns(ct):
    return {t["TrailARN"] for t in paginate(ct, "list_trails", "Trails")}


def _physical_id(cf, stack_id):
    return cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Trail"
    )["StackResourceDetail"]["PhysicalResourceId"]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing TrailName in a stack replaces the trail: a new trail with a new ARN takes the
    Ref, GetAtt and physical id, and the trail under the old name is deleted from CloudTrail.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudtrail-trail.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-updating-stacks-update-behaviors.html
    """
    cf = ctx.client("cloudformation")
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    old = ctx.unique_name("sim2real-xsvc-ctrepl-a-")
    new = ctx.unique_name("sim2real-xsvc-ctrepl-b-")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    arn_of = {n: f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{n}"
              for n in (old, new)}
    bucket = _log_bucket(ctx, s3, partition, sorted(arn_of.values()))

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-ctrepl-stack-"),
                            _template(old, bucket))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    out = stack_outputs(cf, stack_id)
    assert out == {"TrailRef": old, "TrailArn": arn_of[old]}, (
        f"outputs before the rename {out!r}, expected the first trail's name and ARN")
    listed = until(lambda: _listed_arns(ct), lambda arns: arn_of[old] in arns)
    assert arn_of[new] not in listed, "the second trail name is listed before the rename"
    got = ct.get_trail(Name=old)["Trail"]
    assert (got["TrailARN"], got["S3BucketName"]) == (arn_of[old], bucket), (
        f"GetTrail of the first trail read {got!r}")

    cf.update_stack(StackName=stack_id, TemplateBody=_template(new, bucket))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"rename update ended {status!r}"

    out = stack_outputs(cf, stack_id)
    assert out == {"TrailRef": new, "TrailArn": arn_of[new]}, (
        f"outputs after the rename {out!r}, expected the replacement's name and ARN")
    physical = _physical_id(cf, stack_id)
    assert physical == new, f"physical id after the rename is {physical!r}, expected {new!r}"
    deleted = [e["ResourceStatus"] for e in stack_events(cf, stack_id)
               if e["LogicalResourceId"] == "Trail" and e.get("PhysicalResourceId") == old
               and e["ResourceStatus"].startswith("DELETE_")]
    assert deleted == ["DELETE_IN_PROGRESS", "DELETE_COMPLETE"], (
        f"the replaced trail's delete events were {deleted!r}")

    # The old trail is gone from CloudTrail by both a read and the account listing.
    until_raises(lambda: ct.get_trail(Name=old))
    unknown = ("TrailNotFoundException", f"Unknown trail: {old} for the user: {ctx.account}")
    expect_error(lambda: ct.get_trail(Name=old), *unknown)
    listed = until(lambda: _listed_arns(ct),
                   lambda arns: arn_of[new] in arns and arn_of[old] not in arns)
    assert arn_of[new] in listed and arn_of[old] not in listed, "listing did not settle"
    got = ct.get_trail(Name=new)["Trail"]
    assert (got["Name"], got["TrailARN"], got["S3BucketName"]) == (new, arn_of[new], bucket), (
        f"GetTrail of the replacement read {got!r}")
    logging = ct.get_trail_status(Name=new)["IsLogging"]
    assert logging is False, f"the replacement trail's IsLogging is {logging!r}, template said false"

    delete_stack(cf, stack_id)
    until_raises(lambda: ct.get_trail(Name=new))
    unknown = ("TrailNotFoundException", f"Unknown trail: {new} for the user: {ctx.account}")
    expect_error(lambda: ct.get_trail(Name=new), *unknown)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
