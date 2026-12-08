"""deploy-trail-on-bucket-without-cloudtrail-write-grant-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-trail-on-bucket-without-cloudtrail-write-grant-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudtrail"]

# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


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


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


# ---- Check-specific: the template, then run(). ----

_REJECTED = (
    "Invalid request provided: Incorrect S3 bucket policy is detected for bucket: <name> "
    "(Service: CloudTrail, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)
_TRAIL_GONE = ("TrailNotFoundException", "Unknown trail: <name> for the user: <account>")


def _bucket_policy(grant_write):
    """CloudTrail's documented delivery policy, scoped to this trail; optionally without PutObject."""
    source = {"aws:SourceArn": {"Fn::Sub": (
        "arn:${AWS::Partition}:cloudtrail:${AWS::Region}:${AWS::AccountId}:trail/${TrailName}"
    )}}
    statements = [{
        "Sid": "TrailReadsBucketAcl",
        "Effect": "Allow",
        "Principal": {"Service": "cloudtrail.amazonaws.com"},
        "Action": "s3:GetBucketAcl",
        "Resource": {"Fn::GetAtt": ["LogBucket", "Arn"]},
        "Condition": {"StringEquals": source},
    }]
    if grant_write:
        statements.append({
            "Sid": "TrailWritesLogFiles",
            "Effect": "Allow",
            "Principal": {"Service": "cloudtrail.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": {"Fn::Sub": "${LogBucket.Arn}/AWSLogs/${AWS::AccountId}/*"},
            "Condition": {"StringEquals": dict(source, **{
                "s3:x-amz-acl": "bucket-owner-full-control"})},
        })
    return {"Version": "2012-10-17", "Statement": statements}


def _template(trail_name, bucket_name, grant_write):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"TrailName": {"Type": "String", "Default": trail_name}},
        "Resources": {
            "LogBucket": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": bucket_name,
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True, "BlockPublicPolicy": True,
                    "IgnorePublicAcls": True, "RestrictPublicBuckets": True,
                },
            }},
            "LogBucketPolicy": {"Type": "AWS::S3::BucketPolicy", "Properties": {
                "Bucket": {"Ref": "LogBucket"},
                "PolicyDocument": _bucket_policy(grant_write),
            }},
            "Trail": {"Type": "AWS::CloudTrail::Trail", "DependsOn": "LogBucketPolicy",
                      "Properties": {
                          "TrailName": {"Ref": "TrailName"},
                          "S3BucketName": {"Ref": "LogBucket"},
                          "IsLogging": False,
                          "IsMultiRegionTrail": False,
                      }},
        },
        "Outputs": {"TrailRef": {"Value": {"Ref": "Trail"}}},
    })


def _refusal(fn, account, *names):
    """``(code, masked message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), masked(err.get("Message", ""), account, *names)
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def _empty_bucket(s3, bucket):
    """Delete every object in ``bucket`` (CloudTrail writes one when it accepts the bucket)."""
    try:
        keys = [o["Key"] for o in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket)]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for start in range(0, len(keys), 1000):
        batch = [{"Key": k} for k in keys[start:start + 1000]]
        errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch}).get("Errors", [])
        if errors:
            raise AssertionError(f"emptying {bucket} left {errors!r}")


def _own_trail_names(ct, name):
    return [t["Name"] for t in paginate(ct, "list_trails", "Trails") if t["Name"] == name]


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A stack's trail on a bucket whose policy lacks CloudTrail's PutObject grant fails, rolls back.

    CloudTrail refuses the bucket and no trail exists, while the twin with the grant deploys.
    """
    cf = ctx.client("cloudformation")
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    good_trail = ctx.unique_name("sim2real-xsvc-ctgrant-ok-")
    good_bucket = ctx.unique_name("sim2real-xsvc-ctgrant-okb-")
    bad_trail = ctx.unique_name("sim2real-xsvc-ctgrant-no-")
    bad_bucket = ctx.unique_name("sim2real-xsvc-ctgrant-nob-")

    # Control: the same template with the write grant present deploys and CloudTrail serves the trail.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-ctgrant-okstk-"),
                           _template(good_trail, good_bucket, grant_write=True))
    ctx.on_cleanup(lambda: _empty_bucket(s3, good_bucket))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    assert stack_outputs(cf, good_id)["TrailRef"] == good_trail, "control Ref is not the trail name"
    control = ct.get_trail(Name=good_trail)["Trail"]
    assert (control["Name"], control["S3BucketName"]) == (good_trail, good_bucket), (
        f"control trail reads name/bucket {(control['Name'], control['S3BucketName'])!r}"
    )

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-ctgrant-nostk-"),
                          _template(bad_trail, bad_bucket, grant_write=False))
    ctx.on_cleanup(lambda: _empty_bucket(s3, bad_bucket))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"stack without the write grant ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    events = stack_events(cf, bad_id)
    got = handler_reason(failed_reason(events, "Trail"), ctx.account, bad_trail, bad_bucket)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"
    # The bucket and its policy were created first, so the trail is the one resource refused.
    assert ("LogBucketPolicy", "CREATE_COMPLETE") in decisive_rows(events, "LogBucketPolicy"), (
        f"bucket policy rows {decisive_rows(events, 'LogBucketPolicy')!r}"
    )

    # The refused trail never existed: absent from the paginated list and unknown to GetTrail.
    assert _own_trail_names(ct, bad_trail) == [], "the refused trail is listed"
    got = _refusal(lambda: ct.get_trail(Name=bad_trail), ctx.account, bad_trail)
    assert got == _TRAIL_GONE, f"GetTrail of the refused trail {got!r}, expected {_TRAIL_GONE!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
