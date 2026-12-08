"""deploy-trail-update-applies-in-place-then-stack-delete-removes-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-trail-update-applies-in-place-then-stack-delete-removes-it"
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

    The caller grades the error afterwards; a success past the deadline fails.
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


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


# ---- Check-specific: the template, then run(). ----

_PREFIX = "audit-trail"
_GONE = ("TrailNotFoundException", "Unknown trail: <name> for the user: <account>")


def _delivery_policy(prefix):
    """CloudTrail's documented two-statement delivery grant, scoped to this stack's trail."""
    trail = {"Fn::Sub": (
        "arn:${AWS::Partition}:cloudtrail:${AWS::Region}:${AWS::AccountId}:trail/${TrailName}"
    )}
    return {"Version": "2012-10-17", "Statement": [
        {"Sid": "AclRead", "Effect": "Allow",
         "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:GetBucketAcl", "Resource": {"Fn::GetAtt": ["Logs", "Arn"]},
         "Condition": {"StringEquals": {"aws:SourceArn": trail}}},
        {"Sid": "LogWrite", "Effect": "Allow",
         "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:PutObject",
         "Resource": {"Fn::Sub": f"${{Logs.Arn}}/{prefix}/AWSLogs/${{AWS::AccountId}}/*"},
         "Condition": {"StringEquals": {"aws:SourceArn": trail,
                                        "s3:x-amz-acl": "bucket-owner-full-control"}}},
    ]}


def _template(trail, bucket, validation, global_events, tag_value):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"TrailName": {"Type": "String", "Default": trail}},
        "Resources": {
            "Logs": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": bucket,
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True, "BlockPublicPolicy": True,
                    "IgnorePublicAcls": True, "RestrictPublicBuckets": True,
                },
            }},
            "LogsPolicy": {"Type": "AWS::S3::BucketPolicy", "Properties": {
                "Bucket": {"Ref": "Logs"}, "PolicyDocument": _delivery_policy(_PREFIX),
            }},
            "AuditTrail": {"Type": "AWS::CloudTrail::Trail", "DependsOn": "LogsPolicy",
                           "Properties": {
                               "TrailName": {"Ref": "TrailName"},
                               "S3BucketName": {"Ref": "Logs"},
                               "S3KeyPrefix": _PREFIX,
                               "IsLogging": False,
                               "IsMultiRegionTrail": False,
                               "EnableLogFileValidation": validation,
                               "IncludeGlobalServiceEvents": global_events,
                               "Tags": [{"Key": "sim2real-stage", "Value": tag_value}],
                           }},
        },
        "Outputs": {
            "TrailName": {"Value": {"Ref": "AuditTrail"}},
            "TrailArn": {"Value": {"Fn::GetAtt": ["AuditTrail", "Arn"]}},
        },
    })


def _clear_bucket(s3, bucket):
    """Remove every object CloudTrail put in ``bucket`` so the stack can delete it."""
    try:
        keys = [o["Key"] for o in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket)]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for i in range(0, len(keys), 1000):
        resp = s3.delete_objects(
            Bucket=bucket, Delete={"Objects": [{"Key": k} for k in keys[i:i + 1000]]})
        if resp.get("Errors"):
            raise AssertionError(f"objects left in {bucket}: {resp['Errors']!r}")


def _settings(trail):
    keys = ("Name", "S3BucketName", "S3KeyPrefix", "IsMultiRegionTrail", "HomeRegion",
            "LogFileValidationEnabled", "IncludeGlobalServiceEvents", "TrailARN")
    return {k: trail.get(k) for k in keys}


def _listed(ct, name):
    return [(t["Name"], t["TrailARN"]) for t in paginate(ct, "list_trails", "Trails")
            if t["Name"] == name]


def _tags(ct, arn):
    rows = ct.list_tags(ResourceIdList=[arn])["ResourceTagList"]
    return {t["Key"]: t["Value"] for r in rows if r["ResourceId"] == arn
            for t in r.get("TagsList", [])}


def _not_found(fn, account, *names):
    """``(code, masked message)`` of the refusal ``fn()`` raises; success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), masked(err.get("Message", ""), account, *names)
    raise AssertionError(f"the deleted resource still answers: {result!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's CloudTrail trail reads back through CloudTrail and a stack update changes it in place.

    Validation, global events and tags follow the update on the same ARN; the stack delete removes it.
    """
    cf = ctx.client("cloudformation")
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-xsvc-ctupd-")
    trail = ctx.unique_name("sim2real-xsvc-ctupd-t-")
    bucket = ctx.unique_name("sim2real-xsvc-ctupd-b-")

    stack_id = create_stack(ctx, cf, stack, _template(trail, bucket, False, True, "first"))
    ctx.on_cleanup(lambda: _clear_bucket(s3, bucket))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    arn = f"arn:{stack_id.split(':')[1]}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    assert out == {"TrailName": trail, "TrailArn": arn}, f"outputs {out!r}, expected ARN shape {arn!r}"

    # Ref and GetAtt against the paginated ListTrails, an independent read not keyed by the Ref.
    listed = until(lambda: _listed(ct, trail), bool)
    assert listed == [(trail, arn)], f"ListTrails rows for the trail: {listed!r}"
    want = {"Name": trail, "S3BucketName": bucket, "S3KeyPrefix": _PREFIX,
            "IsMultiRegionTrail": False, "HomeRegion": ctx.region,
            "LogFileValidationEnabled": False, "IncludeGlobalServiceEvents": True, "TrailARN": arn}
    got = _settings(ct.get_trail(Name=trail)["Trail"])
    assert got == want, f"GetTrail after create {got!r}, expected {want!r}"
    logging = ct.get_trail_status(Name=arn)["IsLogging"]
    assert logging is False, f"IsLogging false in the template, CloudTrail reports {logging!r}"
    # CloudFormation stamps its own aws:cloudformation:* tags beside the stack and template tags.
    stamped = {"aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
               "aws:cloudformation:logical-id": "AuditTrail", "sim2real": stack}
    tags_now = _tags(ct, arn)
    assert tags_now == dict(stamped, **{"sim2real-stage": "first"}), f"trail tags {tags_now!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(trail, bucket, True, False, "second"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    want.update(LogFileValidationEnabled=True, IncludeGlobalServiceEvents=False)
    got = until(lambda: _settings(ct.get_trail(Name=trail)["Trail"]), lambda g: g == want)
    assert got == want, f"GetTrail after update {got!r}, expected {want!r}"
    tags_now = until(lambda: _tags(ct, arn), lambda t: t.get("sim2real-stage") == "second")
    assert tags_now == dict(stamped, **{"sim2real-stage": "second"}), f"updated tags {tags_now!r}"
    assert stack_outputs(cf, stack_id)["TrailArn"] == arn, "the update moved the trail's ARN"

    # CloudTrail's write when it accepts the bucket leaves an object the bucket delete refuses.
    _clear_bucket(s3, bucket)
    delete_stack(cf, stack_id)
    until_raises(lambda: ct.get_trail(Name=trail))
    got = _not_found(lambda: ct.get_trail(Name=trail), ctx.account, trail)
    assert got == _GONE, f"GetTrail after the stack delete {got!r}, expected {_GONE!r}"
    remaining = until(lambda: _listed(ct, trail), lambda rows: rows == [])
    assert remaining == [], f"ListTrails still lists the deleted trail: {remaining!r}"
    # The status read and the in-place update both worked on this ARN before the delete; the
    # stack owned the bucket too, so its delete removed it.
    by_arn = ("TrailNotFoundException",
              masked(f"Unknown trail: {arn} for the user: {ctx.account}", ctx.account, trail))
    want_dead = {"GetTrailStatus": by_arn, "UpdateTrail": by_arn, "HeadBucket": ("404", "Not Found")}
    got_dead = {
        "GetTrailStatus": _not_found(lambda: ct.get_trail_status(Name=arn), ctx.account, trail),
        "UpdateTrail": _not_found(
            lambda: ct.update_trail(Name=arn, EnableLogFileValidation=False), ctx.account, trail),
        "HeadBucket": _not_found(lambda: s3.head_bucket(Bucket=bucket), ctx.account, bucket),
    }
    assert got_dead == want_dead, f"after the stack delete {got_dead!r}, expected {want_dead!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
