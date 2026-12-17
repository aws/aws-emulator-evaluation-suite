"""deploy-fsx-snapmirror-policy-missing-file-system-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-fsx-snapmirror-policy-missing-file-system-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "fsx"]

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

_REFUSED = (
    "File system '<name>' does not exist. "
    "(Service: FSx, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _file_system_template():
    """One single-AZ ONTAP file system in its own isolated VPC and subnet."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.72.0.0/16"}},
            "NetSubnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Net"},
                "CidrBlock": "10.72.8.0/24",
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
            }},
            "Ontap": {"Type": "AWS::FSx::FileSystem", "Properties": {
                "FileSystemType": "ONTAP",
                "StorageCapacity": 1024,
                "SubnetIds": [{"Ref": "NetSubnet"}],
                "OntapConfiguration": {
                    "DeploymentType": "SINGLE_AZ_1",
                    "ThroughputCapacity": 128,
                    "PreferredSubnetId": {"Ref": "NetSubnet"},
                },
            }},
        },
        "Outputs": {"OntapId": {"Value": {"Ref": "Ontap"}}},
    })


def _policy_template(fs_id, policy_name):
    """A SnapMirror policy scoped to the file system ``fs_id``: the one property under test."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Mirror": {"Type": "AWS::FSx::SnapmirrorPolicy", "Properties": {
            "FileSystemId": fs_id,
            "Name": policy_name,
            "SnapshotCopyMode": "COPY_LATEST_SOURCE_SNAPSHOT",
            "ThrottleInKbps": 1024,
        }}},
        "Outputs": {"MirrorId": {"Value": {"Fn::GetAtt": ["Mirror", "SnapmirrorPolicyId"]}}},
    })


def _scoped(fsx, fs_id):
    """Every SnapMirror policy the file-system-id filter returns for ``fs_id``."""
    return paginate(fsx, "describe_snapmirror_policies", "SnapmirrorPolicies",
                    Filters=[{"Name": "file-system-id", "Values": [fs_id]}])


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack SnapMirror policy naming a file system that does not exist fails and rolls back.

    The handler refuses the missing file system and FSx holds no such policy, while the same
    template naming a live ONTAP file system deploys a policy FSx lists on it.
    """
    cf = ctx.client("cloudformation")
    fsx = ctx.client("fsx")
    absent_fs = "fs-" + uuid.uuid4().hex[:17]
    good_name = ctx.unique_name("sim2real_cfnsmp_ok_").replace("-", "_")
    bad_name = ctx.unique_name("sim2real_cfnsmp_bad_").replace("-", "_")

    base_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnsmp-fs-"),
                           _file_system_template())
    # An ONTAP file system takes tens of minutes to provision; the stack waits on it.
    status = wait_stack(cf, base_id, timeout_s=3600.0)
    assert status == "CREATE_COMPLETE", (
        f"file system stack ended {status!r}: {decisive_rows(stack_events(cf, base_id))!r}"
    )
    fs_id = stack_outputs(cf, base_id)["OntapId"]
    assert re.fullmatch(r"fs-[0-9a-f]{17}", fs_id), f"file system Ref shape {fs_id!r}"

    # Positive control: the identical policy template, naming the live file system.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnsmp-ok-"),
                           _policy_template(fs_id, good_name))
    status = wait_stack(cf, good_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"control policy stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    mirror_id = stack_outputs(cf, good_id)["MirrorId"]
    assert re.fullmatch(r"snapmirrorpol-[0-9a-f]{17}", mirror_id), (
        f"SnapmirrorPolicyId GetAtt shape {mirror_id!r}"
    )
    listed = until(lambda: [p for p in _scoped(fsx, fs_id) if p.get("Name") == good_name],
                   lambda r: len(r) == 1 and r[0].get("Lifecycle") == "CREATED")
    got = (listed[0]["SnapmirrorPolicyId"], listed[0].get("SnapshotCopyMode"))
    assert got == (mirror_id, "COPY_LATEST_SOURCE_SNAPSHOT"), f"control policy reads {got!r}"

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnsmp-bad-"),
                          _policy_template(absent_fs, bad_name))
    status = wait_stack(cf, bad_id, timeout_s=900.0)
    assert status == "ROLLBACK_COMPLETE", f"policy stack on a missing file system ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Mirror")
    got = handler_reason(reason, ctx.account, absent_fs)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"

    # FSx holds no policy for the missing file system, and none of that name on the live one.
    stray = _scoped(fsx, absent_fs)
    assert stray == [], f"policies listed for the missing file system: {stray!r}"
    names = [p.get("Name") for p in _scoped(fsx, fs_id)]
    assert bad_name not in names and good_name in names, f"live file system lists {names!r}"

    # Child stacks first, then the file system; each removal is read back through FSx.
    delete_stack(cf, good_id)
    until_raises(lambda: fsx.describe_snapmirror_policies(SnapmirrorPolicyIds=[mirror_id]),
                 timeout_s=300.0)
    expect_error(lambda: fsx.describe_snapmirror_policies(SnapmirrorPolicyIds=[mirror_id]),
                 "SnapmirrorPolicyNotFound",
                 "Unable to describe SnapMirror policy because the SnapMirror policy is not found")
    delete_stack(cf, bad_id)
    cf.delete_stack(StackName=base_id)
    status = wait_stack(cf, base_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, timeout_s=3600.0)
    assert status == "DELETE_COMPLETE", f"file system stack delete ended {status!r}"
    expect_error(lambda: fsx.describe_file_systems(FileSystemIds=[fs_id]),
                 "FileSystemNotFound", f"File system '{fs_id}' does not exist.")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
