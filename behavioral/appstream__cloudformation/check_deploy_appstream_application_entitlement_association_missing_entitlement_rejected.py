"""deploy-appstream-application-entitlement-association-missing-entitlement-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-appstream-application-entitlement-association-missing-entitlement-rejected"
GROUP = "deploy"
SERVICES = ["appstream", "cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline, seconds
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

_PACKAGE_KEY = "dist/roster.zip"
_ICON_KEY = "img/roster.png"
# A one-pixel PNG for the application icon.
_ICON_PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010802000000907753de"
    "0000000c49444154789c631048d8000001a401217c0ca8280000000049454e44ae426082"
)


def _all(call, key, **kw):
    """Every item under ``key`` across the NextToken pages of an AppStream list call."""
    items, token = [], None
    while True:
        page = call(**kw, **({"NextToken": token} if token else {}))
        items.extend(page[key])
        token = page.get("NextToken")
        if not token:
            return items


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _drop_bucket(s3, bucket):
    """Empty and remove the asset bucket; a bucket already gone is the only tolerated error."""
    try:
        keys = [o["Key"] for o in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket)]
        for key in keys:
            s3.delete_object(Bucket=bucket, Key=key)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _asset_bucket(ctx, s3, partition):
    """A private bucket holding the app block package and the icon, readable by AppStream."""
    bucket = ctx.unique_name("sim2real-asmis-assets-").lower()
    # S3 takes no LocationConstraint for us-east-1, its default Region.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "AppStreamReadsAssets",
            "Effect": "Allow",
            "Principal": {"Service": "appstream.amazonaws.com"},
            "Action": ["s3:GetObject"],
            "Resource": f"arn:{partition}:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))
    s3.put_object(Bucket=bucket, Key=_PACKAGE_KEY, Body=b"PK\x05\x06" + b"\x00" * 18)
    s3.put_object(Bucket=bucket, Key=_ICON_KEY, Body=_ICON_PNG, ContentType="image/png")
    return bucket



_ATTR = [{"Name": "costCenter", "Value": "cc-204"}]


def _template(bucket, app_stack, ent, block, app, link_to):
    resources = {
        "Front": {"Type": "AWS::AppStream::Stack", "Properties": {"Name": app_stack}},
        "Rule": {"Type": "AWS::AppStream::Entitlement", "Properties": {
            "Name": ent, "StackName": {"Ref": "Front"},
            "AppVisibility": "ASSOCIATED", "Attributes": _ATTR,
        }},
        "Block": {"Type": "AWS::AppStream::AppBlock", "Properties": {
            "Name": block, "PackagingType": "APPSTREAM2",
            "SourceS3Location": {"S3Bucket": bucket, "S3Key": _PACKAGE_KEY},
        }},
        "App": {"Type": "AWS::AppStream::Application", "Properties": {
            "Name": app, "LaunchPath": "C:\\Roster\\roster.exe",
            "Platforms": ["WINDOWS_SERVER_2019"], "InstanceFamilies": ["GENERAL_PURPOSE"],
            "IconS3Location": {"S3Bucket": bucket, "S3Key": _ICON_KEY},
            "AppBlockArn": {"Fn::GetAtt": ["Block", "Arn"]},
        }},
    }
    if link_to is not None:
        resources["Link"] = {
            "Type": "AWS::AppStream::ApplicationEntitlementAssociation",
            "DependsOn": ["Rule", "App"],
            "Properties": {"StackName": {"Ref": "Front"}, "EntitlementName": link_to,
                           "ApplicationIdentifier": {"Fn::GetAtt": ["App", "Arn"]}},
        }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


_REJECTED = (
    "Resource of type 'AWS::AppStream::Entitlement' with identifier '<ghost>|<stack>' was not found.",
    "NotFound",
)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation entitlement association naming an entitlement that does not exist fails.

    The update rolls back with the real entitlement still empty; naming the real one then works.
    """
    cf = ctx.client("cloudformation")
    appstream = ctx.client("appstream")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    bucket = _asset_bucket(ctx, s3, partition)
    stack = ctx.unique_name("sim2real-asmis-neg-")
    app_stack = ctx.unique_name("sim2real-asmis-front-")
    ent = ctx.unique_name("sim2real-asmis-rule-")
    block = ctx.unique_name("sim2real-asmis-blk-")
    app = ctx.unique_name("sim2real-asmis-app-")
    ghost = ctx.unique_name("sim2real-asmis-noent-")
    arn = f"arn:{partition}:appstream:{ctx.region}:{ctx.account}:application/{app}"

    stack_id = create_stack(ctx, cf, stack, _template(bucket, app_stack, ent, block, app, None))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )

    def entitled():
        return _all(appstream.list_entitled_applications, "EntitledApplications",
                    StackName=app_stack, EntitlementName=ent)

    cf.update_stack(StackName=stack_id, TemplateBody=_template(
        bucket, app_stack, ent, block, app, ghost))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"update naming a missing entitlement ended {status!r}"
    reason = failed_reason(stack_events(cf, stack_id), "Link")
    message, code = handler_reason(reason, ctx.account)
    tokens = ((app_stack, "<stack>"), (ent, "<entitlement>"), (ghost, "<ghost>"))
    for name, token in sorted(tokens, key=lambda pair: len(pair[0]), reverse=True):
        message = message.replace(name, token)
    got = (message, code)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"
    rows = entitled()
    assert rows == [], f"the real entitlement lists applications after the refusal: {rows!r}"
    code, msg = _refusal(lambda: appstream.list_entitled_applications(
        StackName=app_stack, EntitlementName=ghost))
    no_entitlement = ("EntitlementNotFoundException", "The requested entitlement does not exist.")
    assert (code, msg) == no_entitlement, f"the missing entitlement reads {(code, msg)!r}"

    # Restore the one property: the same association naming the real entitlement succeeds.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(
        bucket, app_stack, ent, block, app, ent))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"association naming the real entitlement ended {status!r}"
    rows = until(entitled, bool)
    assert rows == [{"ApplicationIdentifier": arn}], f"entitled applications {rows!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
