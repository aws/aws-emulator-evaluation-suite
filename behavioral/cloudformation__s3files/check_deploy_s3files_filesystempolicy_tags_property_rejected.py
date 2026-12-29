"""deploy-s3files-filesystempolicy-tags-property-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-s3files-filesystempolicy-tags-property-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3files"]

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


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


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


# ---- Check-specific: the template, then run(). ----

_GONE = ("ResourceNotFoundException", "File system does not exist.")


def _statement(action: str) -> dict:
    """A policy letting this account's root call one S3 Files action on the file system."""
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": action,
        "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
        "Resource": {"Fn::GetAtt": ["Files", "FileSystemArn"]}}]}


def _doc(marker: str, bucket: str, action: str, policy_tags=None) -> str:
    """Versioned bucket, its role, a file system, and a FileSystemPolicy granting ``action``."""
    label = [{"Key": "sim2real-policy-case", "Value": marker}]
    arn = {"Fn::GetAtt": ["Store", "Arn"]}
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "elasticfilesystem.amazonaws.com"}}]}
    access = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "s3:*",
        "Resource": [arn, {"Fn::Join": ["", [arn, "/*"]]}]}]}
    policy = {"FileSystemId": {"Fn::GetAtt": ["Files", "FileSystemId"]},
              "Policy": _statement(action)}
    if policy_tags is not None:
        policy["Tags"] = policy_tags
    resources = {
        "Store": {"Type": "AWS::S3::Bucket", "Properties": {
            "BucketName": bucket, "Tags": label,
            "VersioningConfiguration": {"Status": "Enabled"}}},
        "Access": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": trust, "Tags": label,
            "Policies": [{"PolicyName": "store-access", "PolicyDocument": access}]}},
        "Files": {"Type": "AWS::S3Files::FileSystem", "Properties": {
            "Bucket": arn, "Tags": label, "RoleArn": {"Fn::GetAtt": ["Access", "Arn"]}}},
        "Grant": {"Type": "AWS::S3Files::FileSystemPolicy", "Properties": policy},
    }
    outputs = {
        "Arn": {"Value": {"Ref": "Files"}},
        "Id": {"Value": {"Fn::GetAtt": ["Files", "FileSystemId"]}},
        "Grant": {"Value": {"Ref": "Grant"}},
    }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _fs_shaped(ctx, outputs: dict) -> None:
    """The exported file system id has the S3 Files shape and its ARN names it in this account."""
    fs_id = outputs["Id"]
    assert re.fullmatch(r"fs-[0-9a-f]{17,40}", fs_id), f"file system id {fs_id!r} is not fs-<hex>"
    tail = re.escape(f":s3files:{ctx.region}:{ctx.account}:file-system/{fs_id}")
    assert re.fullmatch(r"arn:aws[-a-z]*" + tail, outputs["Arn"]), (
        f"file system ARN {outputs['Arn']!r} does not name {fs_id!r} in this account and Region"
    )


def _granted(s3files, fs_id: str) -> list:
    """The actions the file system's live policy grants, sorted."""
    doc = json.loads(s3files.get_file_system_policy(fileSystemId=fs_id)["policy"])
    acts = [st["Action"] for st in doc["Statement"]]
    return sorted(a for x in acts for a in ([x] if isinstance(x, str) else x))


def _refused_keys(events: list, logical_id: str) -> list:
    """The (resource, property) pairs the first UPDATE_FAILED reason of ``logical_id`` names as
    not permitted by the resource's schema; a reason of another form fails."""
    reasons = [e.get("ResourceStatusReason", "") for e in events
               if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == "UPDATE_FAILED"]
    assert reasons, f"{logical_id} has no UPDATE_FAILED event"
    found = re.fullmatch(r"Properties validation failed for resource (\w+) with message:\s*(.*)",
                         reasons[0], re.S)
    assert found, f"{logical_id} failed for a reason other than property validation: {reasons[0]!r}"
    keys = re.findall(r"#: extraneous key \[(\w+)\] is not permitted", found[2])
    return [(found[1], k) for k in keys]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """AWS::S3Files::FileSystemPolicy takes no Tags: an update adding Tags to it is refused and
    leaves the live policy as it was, while the same update without Tags replaces the policy.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-s3files-filesystempolicy.html
    """
    s3files = ctx.client("s3files")
    cf = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-s3fpol-")
    bucket = ctx.unique_name("sim2real-s3fpol-").lower()[:63]

    stack_id = create_stack(ctx, cf, stack, _doc(stack, bucket, "s3files:GetFileSystem"),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    _fs_shaped(ctx, out)
    assert out["Grant"] == out["Id"], f"policy Ref {out['Grant']!r} != file system id"
    got = until(lambda: _granted(s3files, out["Id"]), lambda a: a == ["s3files:GetFileSystem"])
    assert got == ["s3files:GetFileSystem"], f"policy grants {got!r}"

    bad = _doc(stack, bucket, "s3files:ListAccessPoints",
               policy_tags=[{"Key": "sim2real-policy-case", "Value": stack}])
    cf.update_stack(StackName=stack_id, TemplateBody=bad, Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    events = stack_events(cf, stack_id)
    began = [i for i, e in enumerate(events) if e["LogicalResourceId"] == stack
             and e["ResourceStatus"] == "UPDATE_IN_PROGRESS"]
    assert len(began) == 1, f"expected one stack update, events {decisive_rows(events)!r}"
    update = events[began[0]:]
    got = (status, decisive_rows(update))
    want = ("UPDATE_ROLLBACK_COMPLETE",
            [("Grant", "UPDATE_FAILED"), ("Grant", "UPDATE_COMPLETE"),
             (stack, "UPDATE_ROLLBACK_COMPLETE")])
    assert got == want, f"tagged policy update {got!r}, expected {want!r}"
    got = _refused_keys(update, "Grant")
    assert got == [("Grant", "Tags")], f"the tagged update was refused for {got!r}, not Tags"
    got = _granted(s3files, out["Id"])
    assert got == ["s3files:GetFileSystem"], f"after the refused update the policy grants {got!r}"

    # The identical change without Tags is accepted and reaches the live policy.
    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_IAM"],
                    TemplateBody=_doc(stack, bucket, "s3files:ListAccessPoints"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"untagged update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    got = until(lambda: _granted(s3files, out["Id"]),
                lambda a: a == ["s3files:ListAccessPoints"])
    assert got == ["s3files:ListAccessPoints"], f"policy grants {got!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: s3files.get_file_system(fileSystemId=out["Id"]), timeout_s=300.0)
    expect_error(lambda: s3files.get_file_system(fileSystemId=out["Id"]), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
