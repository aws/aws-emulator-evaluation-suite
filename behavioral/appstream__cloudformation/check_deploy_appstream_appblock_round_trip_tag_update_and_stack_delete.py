"""deploy-appstream-appblock-round-trip-tag-update-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-appstream-appblock-round-trip-tag-update-and-stack-delete"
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


# ---- Check-specific: the source bucket, the template, then run(). ----

_POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
_SCRIPT_ARGS = r"-File C:\AppStream\AppBlocks\mount.ps1"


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


def _source_bucket(ctx, s3):
    """A private, tagged bucket holding the app block's virtual disk and setup script."""
    bucket = ctx.unique_name("sim2real-asab-src-").lower()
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
    s3.put_object(Bucket=bucket, Key="blocks/tool.vhdx", Body=b"sim2real app block disk")
    s3.put_object(Bucket=bucket, Key="blocks/mount.ps1",
                  Body=b"Write-Output 'sim2real app block setup'\r\n")
    return bucket


def _policy(partition, account, bucket, prefix):
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "AppStreamReadsAppBlockObjects",
            "Effect": "Allow",
            "Principal": {"Service": "appstream.amazonaws.com"},
            "Action": "s3:GetObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/{prefix}/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    }


def _template(block_name, bucket, tier):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "SourcePolicy": {"Type": "AWS::S3::BucketPolicy", "Properties": {
                "Bucket": bucket,
                "PolicyDocument": {"Fn::Sub": [
                    json.dumps(_policy("${AWS::Partition}", "${AWS::AccountId}", bucket,
                                       "blocks")),
                    {},
                ]},
            }},
            "Block": {"Type": "AWS::AppStream::AppBlock", "DependsOn": "SourcePolicy",
                      "Properties": {
                "Name": block_name,
                "DisplayName": "Sim2real tool block",
                "Description": "App block declared by a stack",
                "PackagingType": "CUSTOM",
                "SourceS3Location": {"S3Bucket": bucket, "S3Key": "blocks/tool.vhdx"},
                "SetupScriptDetails": {
                    "ScriptS3Location": {"S3Bucket": bucket, "S3Key": "blocks/mount.ps1"},
                    "ExecutablePath": _POWERSHELL,
                    "ExecutableParameters": _SCRIPT_ARGS,
                    "TimeoutInSeconds": 60,
                },
                "Tags": [{"Key": "sim2real-tier", "Value": tier}],
            }},
        },
        "Outputs": {
            "BlockRef": {"Value": {"Ref": "Block"}},
            "BlockArn": {"Value": {"Fn::GetAtt": ["Block", "Arn"]}},
        },
    })


def _failures(events):
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason")) for e in events
            if e["ResourceStatus"].endswith("_FAILED")]


def _all_app_blocks(appstream):
    """Every app block in the Region, following NextToken (the client offers no paginator)."""
    blocks, kw = [], {}
    while True:
        page = appstream.describe_app_blocks(**kw)
        blocks.extend(page.get("AppBlocks", []))
        if not page.get("NextToken"):
            return blocks
        kw = {"NextToken": page["NextToken"]}


def _own(appstream, name):
    return [b for b in _all_app_blocks(appstream) if b["Name"] == name]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's AppStream app block reads back with every templated property, Ref and GetAtt.

    A tag-only update keeps the same app block, and deleting the stack removes it from AppStream.
    """
    cf = ctx.client("cloudformation")
    appstream = ctx.client("appstream")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-asab-rt-")
    block_name = ctx.unique_name("sim2real-asab-blk-")

    bucket = _source_bucket(ctx, s3)

    stack_id = create_stack(ctx, cf, stack, _template(block_name, bucket, "first"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {_failures(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:appstream:{ctx.region}:{ctx.account}:app-block/{block_name}"

    # Ref against an independent listing of every app block, filtered to the declared name.
    listed = until(lambda: _own(appstream, block_name), bool)
    assert [b["Arn"] for b in listed] == [out["BlockRef"]], (
        f"DescribeAppBlocks found {[b['Arn'] for b in listed]!r} for Ref {out['BlockRef']!r}"
    )
    assert (out["BlockRef"], out["BlockArn"]) == (arn, arn), (
        f"Ref {out['BlockRef']!r}, GetAtt Arn {out['BlockArn']!r}, expected {arn!r}"
    )
    block = appstream.describe_app_blocks(Arns=[arn])["AppBlocks"][0]
    got = {k: block.get(k) for k in ("Name", "DisplayName", "Description", "PackagingType",
                                     "State", "SourceS3Location", "SetupScriptDetails")}
    want = {
        "Name": block_name,
        "DisplayName": "Sim2real tool block",
        "Description": "App block declared by a stack",
        "PackagingType": "CUSTOM",
        "State": "ACTIVE",
        "SourceS3Location": {"S3Bucket": bucket, "S3Key": "blocks/tool.vhdx"},
        "SetupScriptDetails": {
            "ScriptS3Location": {"S3Bucket": bucket, "S3Key": "blocks/mount.ps1"},
            "ExecutablePath": _POWERSHELL,
            "ExecutableParameters": _SCRIPT_ARGS,
            "TimeoutInSeconds": 60,
        },
    }
    assert got == want, f"app block reads {got!r}, expected {want!r}"
    policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    want_policy = _policy(partition, ctx.account, bucket, "blocks")
    assert policy == want_policy, f"bucket policy {policy!r}, expected {want_policy!r}"
    block_tags = appstream.list_tags_for_resource(ResourceArn=arn).get("Tags", {})
    assert block_tags == {"sim2real": stack, "sim2real-tier": "first"}, f"tags {block_tags!r}"

    # Tags update without interruption: the same app block (CreatedTime) carries the new value.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(block_name, bucket, "second"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"tag update ended {status!r}"
    assert stack_outputs(cf, stack_id)["BlockRef"] == arn, "the tag update replaced the block"
    retagged = until(
        lambda: appstream.list_tags_for_resource(ResourceArn=arn).get("Tags", {}),
        lambda t: t.get("sim2real-tier") == "second",
    )
    assert retagged == {"sim2real": stack, "sim2real-tier": "second"}, f"tags {retagged!r}"
    after = appstream.describe_app_blocks(Arns=[arn])["AppBlocks"][0]
    assert after["CreatedTime"] == block["CreatedTime"], (
        f"CreatedTime {after['CreatedTime']!r} != {block['CreatedTime']!r}: block was replaced"
    )

    delete_stack(cf, stack_id)
    until(lambda: _own(appstream, block_name), lambda found: found == [])
    try:
        appstream.describe_app_blocks(Arns=[arn])
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
    else:
        raise AssertionError("DescribeAppBlocks still answers for the deleted app block")
    want = ("ResourceNotFoundException",
            f"The App block {arn} for account {ctx.account} does not exist.")
    assert got == want, f"read after the stack delete raised {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
