"""deploy-s3files-filesystem-bucket-change-replaces-file-system."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-s3files-filesystem-bucket-change-replaces-file-system"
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


def _doc(marker: str, names: tuple, use: str) -> str:
    """Two versioned buckets, a role S3 Files assumes for both, and a file system on ``use``."""
    label = [{"Key": "sim2real-bucket-case", "Value": marker}]
    arns = {lid: {"Fn::GetAtt": [lid, "Arn"]} for lid in ("East", "West")}
    grants = []
    for arn in arns.values():
        grants += [arn, {"Fn::Join": ["", [arn, "/*"]]}]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "elasticfilesystem.amazonaws.com"}}]}
    access = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "s3:*", "Resource": grants}]}
    resources = {
        lid: {"Type": "AWS::S3::Bucket", "Properties": {
            "BucketName": name, "Tags": label,
            "VersioningConfiguration": {"Status": "Enabled"}}}
        for lid, name in zip(("East", "West"), names)
    }
    resources["Access"] = {"Type": "AWS::IAM::Role", "Properties": {
        "AssumeRolePolicyDocument": trust, "Tags": label,
        "Policies": [{"PolicyName": "both-stores", "PolicyDocument": access}]}}
    resources["Files"] = {"Type": "AWS::S3Files::FileSystem", "Properties": {
        "Bucket": arns[use], "Tags": label, "RoleArn": {"Fn::GetAtt": ["Access", "Arn"]}}}
    outputs = {
        "Arn": {"Value": {"Ref": "Files"}},
        "Id": {"Value": {"Fn::GetAtt": ["Files", "FileSystemId"]}},
        "East": {"Value": arns["East"]},
        "West": {"Value": arns["West"]},
    }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _preview(cf, stack_id: str, body: str, label: str) -> dict:
    """An UPDATE change set for ``body``, polled to a final status, with every page of Changes."""
    cs = cf.create_change_set(StackName=stack_id, ChangeSetName=label, ChangeSetType="UPDATE",
                              TemplateBody=body, Capabilities=["CAPABILITY_IAM"])["Id"]
    deadline = time.monotonic() + 180
    while True:
        desc = cf.describe_change_set(ChangeSetName=cs)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        assert time.monotonic() < deadline, f"change set still {desc['Status']!r}"
        time.sleep(2)
    changes = list(desc.get("Changes", []))
    token = desc.get("NextToken")
    while token:
        page = cf.describe_change_set(ChangeSetName=cs, NextToken=token)
        changes.extend(page.get("Changes", []))
        token = page.get("NextToken")
    desc["Changes"] = changes
    return desc


def _planned(desc: dict, logical_id: str) -> tuple:
    """(Action, Replacement, PhysicalResourceId, sorted (property, RequiresRecreation)) for one id."""
    rows = [c["ResourceChange"] for c in desc["Changes"]
            if c.get("ResourceChange", {}).get("LogicalResourceId") == logical_id]
    assert len(rows) == 1, f"change set rows for {logical_id}: {rows!r}"
    rc = rows[0]
    props = sorted((d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                   for d in rc.get("Details", []) if d["Target"].get("Attribute") == "Properties")
    return rc.get("Action"), rc.get("Replacement"), rc.get("PhysicalResourceId"), props


def _fs_shaped(ctx, outputs: dict) -> None:
    """The exported file system id has the S3 Files shape and its ARN names it in this account."""
    fs_id = outputs["Id"]
    assert re.fullmatch(r"fs-[0-9a-f]{17,40}", fs_id), f"file system id {fs_id!r} is not fs-<hex>"
    tail = re.escape(f":s3files:{ctx.region}:{ctx.account}:file-system/{fs_id}")
    assert re.fullmatch(r"arn:aws[-a-z]*" + tail, outputs["Arn"]), (
        f"file system ARN {outputs['Arn']!r} does not name {fs_id!r} in this account and Region"
    )


def _ours(s3files, bucket_arn: str) -> list:
    return sorted(f["fileSystemId"] for f in
                  paginate(s3files, "list_file_systems", "fileSystems", bucket=bucket_arn))


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Changing Bucket on a CloudFormation AWS::S3Files::FileSystem replaces it: the change set
    plans a replacement, the first bucket then lists no file system, the second lists one new
    file system on it, and the original file system no longer exists.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-s3files-filesystem.html
    """
    s3files = ctx.client("s3files")
    cf = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-s3fbkt-")
    names = tuple(ctx.unique_name(f"sim2real-s3fbkt-{side}-").lower()[:63]
                  for side in ("e", "w"))

    stack_id = create_stack(ctx, cf, stack, _doc(stack, names, "East"),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    first = stack_outputs(cf, stack_id)
    _fs_shaped(ctx, first)
    east, west = first["East"], first["West"]
    on_east = until(lambda: _ours(s3files, east), lambda ids: ids == [first["Id"]])
    old = s3files.get_file_system(fileSystemId=on_east[0])
    got = (old["fileSystemArn"], old["bucket"], old["status"])
    assert got == (first["Arn"], east, "available"), f"original reads {got!r}"
    assert _ours(s3files, west) == [], "the second bucket lists a file system before the update"

    plan = _preview(cf, stack_id, _doc(stack, names, "West"), "sim2real-bucket-move")
    assert plan["Status"] == "CREATE_COMPLETE", f"change set {plan['Status']!r}"
    got = _planned(plan, "Files")
    want = ("Modify", "True", first["Arn"], [("Bucket", "Always")])
    assert got == want, f"planned change {got!r}, expected {want!r}"
    changed = sorted(c["ResourceChange"]["LogicalResourceId"] for c in plan["Changes"])
    assert changed == ["Files"], f"the bucket change also plans changes to {changed!r}"

    cf.execute_change_set(ChangeSetName=plan["ChangeSetId"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Files')!r}"
    )
    second = stack_outputs(cf, stack_id)
    _fs_shaped(ctx, second)
    assert second["Id"] != first["Id"] and second["Arn"] != first["Arn"], (
        f"the file system kept its identity across a Bucket change: {second['Id']!r}"
    )

    on_west = until(lambda: _ours(s3files, west), lambda ids: ids == [second["Id"]],
                    timeout_s=300.0)
    new = s3files.get_file_system(fileSystemId=on_west[0])
    got = (new["fileSystemArn"], new["bucket"], new["roleArn"], new["status"])
    want = (second["Arn"], west, old["roleArn"], "available")
    assert got == want, f"replacement reads {got!r}, expected {want!r}"
    left = until(lambda: _ours(s3files, east), lambda ids: ids == [], timeout_s=300.0)
    assert left == [], f"the first bucket still lists {left!r}"
    until_raises(lambda: s3files.get_file_system(fileSystemId=first["Id"]), timeout_s=300.0)
    expect_error(lambda: s3files.get_file_system(fileSystemId=first["Id"]), *_GONE)

    delete_stack(cf, stack_id)
    until_raises(lambda: s3files.get_file_system(fileSystemId=second["Id"]), timeout_s=300.0)
    expect_error(lambda: s3files.get_file_system(fileSystemId=second["Id"]), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
