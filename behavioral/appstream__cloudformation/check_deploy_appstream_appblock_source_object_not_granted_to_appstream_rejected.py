"""deploy-appstream-appblock-source-object-not-granted-to-appstream-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-appstream-appblock-source-object-not-granted-to-appstream-rejected"
GROUP = "deploy"
SERVICES = ["appstream", "cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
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


# ---- Check-specific: the source bucket, the template, then run(). ----

_POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket):
    for obj in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _all_app_blocks(appstream):
    """Every app block in the Region, following NextToken (the client offers no paginator)."""
    blocks, kw = [], {}
    while True:
        page = appstream.describe_app_blocks(**kw)
        blocks.extend(page.get("AppBlocks", []))
        if not page.get("NextToken"):
            return blocks
        kw = {"NextToken": page["NextToken"]}


def _block_names(appstream, *names):
    return sorted(b["Name"] for b in _all_app_blocks(appstream) if b["Name"] in names)


def _source_bucket(ctx, s3, label):
    """A private, tagged bucket holding an app block's virtual disk and setup script."""
    bucket = ctx.unique_name(f"sim2real-asab-{label}-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
    })
    s3.put_object(Bucket=bucket, Key="pkg/disk.vhdx", Body=b"sim2real disk image bytes")
    s3.put_object(Bucket=bucket, Key="pkg/setup.ps1", Body=b"Write-Output 'mount'\r\n")
    return bucket


def _template(block_name, bucket, timeout_s, granted_prefix):
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "appstream.amazonaws.com"},
            "Action": "s3:GetObject",
            "Resource": f"arn:${{AWS::Partition}}:s3:::{bucket}/{granted_prefix}/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": "${AWS::AccountId}"}},
        }],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Grant": {"Type": "AWS::S3::BucketPolicy", "Properties": {
                "Bucket": bucket, "PolicyDocument": {"Fn::Sub": json.dumps(grant)},
            }},
            "Block": {"Type": "AWS::AppStream::AppBlock", "DependsOn": "Grant", "Properties": {
                "Name": block_name,
                "PackagingType": "CUSTOM",
                "SourceS3Location": {"S3Bucket": bucket, "S3Key": "pkg/disk.vhdx"},
                "SetupScriptDetails": {
                    "ScriptS3Location": {"S3Bucket": bucket, "S3Key": "pkg/setup.ps1"},
                    "ExecutablePath": _POWERSHELL,
                    "TimeoutInSeconds": timeout_s,
                },
            }},
        },
        "Outputs": {"BlockArn": {"Value": {"Fn::GetAtt": ["Block", "Arn"]}}},
    })


def _failures(events):
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason")) for e in events
            if e["ResourceStatus"].endswith("_FAILED")]


_REJECTED = (
    "Your AWS account does not own the S3 object 'pkg/disk.vhdx' in bucket '<name>', or the "
    "WorkSpaces Applications service does not have s3:GetObject permission to access this "
    "object. For more details, please refer "
    "https://docs.aws.amazon.com/appstream2/latest/developerguide/store-s3-bucket.html "
    "(Service: AppStream, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack's app block whose bucket policy grants AppStream another prefix fails and rolls back.

    AppStream refuses a source object it may not read and keeps no app block; a granted one deploys.
    """
    cf = ctx.client("cloudformation")
    appstream = ctx.client("appstream")
    s3 = ctx.client("s3")
    good_block = ctx.unique_name("sim2real-asab-gok-")
    bad_block = ctx.unique_name("sim2real-asab-gno-")
    good_bucket = _source_bucket(ctx, s3, "gok")
    bad_bucket = _source_bucket(ctx, s3, "gno")

    # Positive control: the same template whose policy grants the prefix holding the objects.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-asab-goks-"),
                           _template(good_block, good_bucket, 60, "pkg"))
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-asab-gnos-"),
                          _template(bad_block, bad_bucket, 60, "other"))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {_failures(stack_events(cf, good_id))!r}"
    )
    partition = good_id.split(":")[1]
    good_arn = f"arn:{partition}:appstream:{ctx.region}:{ctx.account}:app-block/{good_block}"
    listed = until(lambda: _block_names(appstream, good_block), bool)
    assert listed == [good_block], f"control app block listed as {listed!r}"
    source = appstream.describe_app_blocks(Arns=[good_arn])["AppBlocks"][0]["SourceS3Location"]
    assert source == {"S3Bucket": good_bucket, "S3Key": "pkg/disk.vhdx"}, f"source {source!r}"

    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"rejected stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Block")
    got = handler_reason(reason, ctx.account, bad_block, bad_bucket)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # The handler refused the create, so the app block never existed for a read to race.
    bad_arn = f"arn:{partition}:appstream:{ctx.region}:{ctx.account}:app-block/{bad_block}"
    assert _block_names(appstream, bad_block) == [], "the refused app block is listed"
    expect_error(lambda: appstream.describe_app_blocks(Arns=[bad_arn]),
                 "ResourceNotFoundException",
                 f"The App block {bad_arn} for account {ctx.account} does not exist.")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
