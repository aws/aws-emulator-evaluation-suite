"""deploy-cfn-efs-maxio-replacement-under-elastic-throughput-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-efs-maxio-replacement-under-elastic-throughput-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "efs"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
_FS_ID = re.compile(r"fs-[0-9a-f]{8,40}")
_UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"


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

    Grade the error afterwards with _refusal; a success past the deadline fails.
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


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


# ---- Check-specific ----


def _template(label, performance_mode):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Share": {"Type": "AWS::EFS::FileSystem", "Properties": {
            "PerformanceMode": performance_mode,
            "ThroughputMode": "elastic",
            "FileSystemTags": [{"Key": "Name", "Value": label}],
        }}},
        "Outputs": {"ShareId": {"Value": {"Ref": "Share"}}},
    })


def _read(efs, fs_id):
    fs = efs.describe_file_systems(FileSystemId=fs_id)["FileSystems"][0]
    names = [t["Value"] for t in fs["Tags"] if t["Key"] == "Name"]
    return fs["PerformanceMode"], fs["ThroughputMode"], fs["LifeCycleState"], names


def _tagged_with(efs, stack):
    return sorted(
        fs["FileSystemId"] for fs in paginate(efs, "describe_file_systems", "FileSystems")
        if {"Key": "sim2real", "Value": stack} in fs.get("Tags", [])
    )


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Replacing an elastic-throughput AWS::EFS::FileSystem with PerformanceMode maxIO is refused:
    the update rolls back, the original file system stays as it was and the stack still updates.

    Reference: https://docs.aws.amazon.com/efs/latest/ug/performance.html
    """
    cf = ctx.client("cloudformation")
    efs = ctx.client("efs")
    stack = ctx.unique_name("sim2real-cfnefs-maxio-")

    # The legal neighbour deploys: generalPurpose with elastic throughput.
    stack_id = create_stack(ctx, cf, stack, _template(stack, "generalPurpose"))
    stack_arn = (rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
                 rf"stack/{re.escape(stack)}/{_UUID}")
    assert re.fullmatch(stack_arn, stack_id), "CreateStack StackId is not this stack's ARN"
    status = wait_stack(cf, stack_id, timeout_s=420.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    fs_id = stack_outputs(cf, stack_id)["ShareId"]
    assert _FS_ID.fullmatch(fs_id), f"ShareId output is not a file system id: {len(fs_id)} chars"
    original = _read(efs, fs_id)
    assert original == ("generalPurpose", "elastic", "available", [stack]), (
        f"deployed file system reads {original!r}"
    )

    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, "maxIO"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    events = stack_events(cf, stack_id)
    rows = decisive_rows(events, "Share")
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"maxIO update ended {status!r}: {rows!r}"
    assert rows[-1] != ("Share", "UPDATE_COMPLETE") and ("Share", "UPDATE_FAILED") in rows, (
        f"the file system's own rows do not show the refused replacement: {rows!r}"
    )
    reasons = [e.get("ResourceStatusReason", "") for e in events
               if (e["LogicalResourceId"], e["ResourceStatus"]) == ("Share", "UPDATE_FAILED")]
    # The refusal is EFS's own validation answer; only the request ids differ per run.
    refused = re.compile(
        r'Resource handler returned message: "Elastic throughput is not available for file '
        r'systems using MaxIO performance mode\. \(Service: Efs, Status Code: 400, '
        rf'Request ID: {_UUID}\)(?: \(SDK Attempt Count: \d+\))?" '
        rf"\(RequestToken: {_UUID}, HandlerErrorCode: InvalidRequest\)"
    )
    assert len(reasons) == 1 and refused.fullmatch(reasons[0]), (
        f"Share UPDATE_FAILED reasons {reasons!r}, expected the EFS MaxIO/elastic refusal"
    )

    # Nothing was replaced: same id, same settings, and no second file system carries the stack tag.
    kept = stack_outputs(cf, stack_id)["ShareId"]
    assert kept == fs_id, "the rolled-back stack points at a different file system"
    unchanged = _read(efs, fs_id)
    assert unchanged == original, f"after the rollback the file system reads {unchanged!r}"
    owned = _tagged_with(efs, stack)
    assert owned == [fs_id], f"file systems tagged for this stack: {len(owned)}, expected only the original"

    # The stack is not wedged: an in-place property change still applies to the same file system.
    relabel = f"{stack}-b"
    cf.update_stack(StackName=stack_id, TemplateBody=_template(relabel, "generalPurpose"))
    status = wait_stack(cf, stack_id, timeout_s=420.0)
    assert status == "UPDATE_COMPLETE", f"in-place relabel ended {status!r}"
    relabelled = _read(efs, fs_id)
    assert relabelled == ("generalPurpose", "elastic", "available", [relabel]), (
        f"after the in-place update the file system reads {relabelled!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: _read(efs, fs_id), timeout_s=240.0)
    gone = _refusal(lambda: _read(efs, fs_id))
    want = ("FileSystemNotFound", f"File system '{fs_id}' does not exist.")
    assert gone == want, f"read of the deleted file system answered {gone!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
