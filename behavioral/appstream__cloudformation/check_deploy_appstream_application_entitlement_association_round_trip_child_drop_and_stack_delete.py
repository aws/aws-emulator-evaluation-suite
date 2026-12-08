"""deploy-appstream-application-entitlement-association-round-trip-child-drop-and-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-appstream-application-entitlement-association-round-trip-child-drop-and-stack-delete"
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

_PACKAGE_KEY = "bundles/ledger.zip"
_ICON_KEY = "art/ledger.png"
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
    bucket = ctx.unique_name("sim2real-asent-assets-").lower()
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


_ATTR = [{"Name": "department", "Value": "finance"}]


def _template(bucket, app_stack, ent, block, app, with_association=True):
    resources = {
        "Portal": {"Type": "AWS::AppStream::Stack", "Properties": {"Name": app_stack}},
        "Grant": {"Type": "AWS::AppStream::Entitlement", "Properties": {
            "Name": ent, "StackName": {"Ref": "Portal"},
            "AppVisibility": "ASSOCIATED", "Attributes": _ATTR,
        }},
        "Block": {"Type": "AWS::AppStream::AppBlock", "Properties": {
            "Name": block, "PackagingType": "APPSTREAM2",
            "SourceS3Location": {"S3Bucket": bucket, "S3Key": _PACKAGE_KEY},
        }},
        "App": {"Type": "AWS::AppStream::Application", "Properties": {
            "Name": app, "LaunchPath": "C:\\Ledger\\ledger.exe",
            "Platforms": ["WINDOWS_SERVER_2019"], "InstanceFamilies": ["GENERAL_PURPOSE"],
            "IconS3Location": {"S3Bucket": bucket, "S3Key": _ICON_KEY},
            "AppBlockArn": {"Fn::GetAtt": ["Block", "Arn"]},
        }},
    }
    outputs = {"AppArn": {"Value": {"Fn::GetAtt": ["App", "Arn"]}}}
    if with_association:
        resources["Entitle"] = {
            "Type": "AWS::AppStream::ApplicationEntitlementAssociation",
            "DependsOn": ["Grant"],
            "Properties": {"StackName": {"Ref": "Portal"}, "EntitlementName": ent,
                           "ApplicationIdentifier": {"Fn::GetAtt": ["App", "Arn"]}},
        }
        outputs["EntitleRef"] = {"Value": {"Ref": "Entitle"}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation entitlement association lists the application under the entitlement.

    Its Ref joins stack, entitlement and application; dropping it unlists the application while
    the entitlement stays; the stack delete removes AppStream stack, entitlement and application.
    """
    cf = ctx.client("cloudformation")
    appstream = ctx.client("appstream")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    bucket = _asset_bucket(ctx, s3, partition)
    stack = ctx.unique_name("sim2real-asent-rt-")
    app_stack = ctx.unique_name("sim2real-asent-portal-")
    ent = ctx.unique_name("sim2real-asent-grant-")
    block = ctx.unique_name("sim2real-asent-blk-")
    app = ctx.unique_name("sim2real-asent-app-")

    stack_id = create_stack(ctx, cf, stack, _template(bucket, app_stack, ent, block, app))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    arn = f"arn:{partition}:appstream:{ctx.region}:{ctx.account}:application/{app}"
    assert out["AppArn"] == arn, f"application Arn {out['AppArn']!r}, expected {arn!r}"
    assert out["EntitleRef"] == f"{app_stack}|{ent}|{arn}", (
        f"association Ref {out['EntitleRef']!r}, expected StackName|EntitlementName|Arn"
    )

    def entitled():
        return _all(appstream.list_entitled_applications, "EntitledApplications",
                    StackName=app_stack, EntitlementName=ent)

    rows = until(entitled, bool)
    assert rows == [{"ApplicationIdentifier": arn}], f"entitled applications {rows!r}"

    # Child before parent: the update drops only the association; the entitlement still answers.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(
        bucket, app_stack, ent, block, app, with_association=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"association-dropping update ended {status!r}"
    rows = until(entitled, lambda r: r == [])
    assert rows == [], f"application still entitled after the association was dropped: {rows!r}"
    grants = _all(appstream.describe_entitlements, "Entitlements", StackName=app_stack)
    kept = [(g["Name"], g["AppVisibility"], g["Attributes"]) for g in grants]
    assert kept == [(ent, "ASSOCIATED", _ATTR)], f"entitlements after the drop {kept!r}"
    apps = [a["Arn"] for a in _all(appstream.describe_applications, "Applications")
            if a["Name"] == app]
    assert apps == [arn], f"the application itself must remain, listing shows {apps!r}"

    delete_stack(cf, stack_id)
    code, msg = _refusal(entitled)
    assert (code, masked(msg, ctx.account, ent, app_stack)) == (
        "ResourceNotFoundException", "The stack <name> for account <account> does not exist."), (
        f"ListEntitledApplications after the stack delete refused {(code, msg)!r}"
    )
    code, msg = _refusal(lambda: appstream.describe_entitlements(StackName=app_stack))
    assert (code, masked(msg, ctx.account, app_stack)) == (
        "ResourceNotFoundException", "The stack <name> for account <account> does not exist."), (
        f"DescribeEntitlements after the stack delete refused {(code, msg)!r}"
    )
    apps = until(lambda: [a for a in _all(appstream.describe_applications, "Applications")
                          if a["Name"] == app], lambda r: r == [])
    assert apps == [], f"application still listed after the stack delete: {apps!r}"
    code, msg = _refusal(lambda: appstream.describe_applications(Arns=[arn]))
    want_gone = ("ResourceNotFoundException",
                 f"The application arn:{partition}:appstream:{ctx.region}:<account>:application/"
                 "<app> for account <account> does not exist.")
    got = (code, masked(msg, ctx.account).replace(app, "<app>"))
    assert got == want_gone, f"DescribeApplications by the deleted Arn refused {(code, msg)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
