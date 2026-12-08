"""deploy-fsx-snapshot-policy-on-missing-file-system-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-fsx-snapshot-policy-on-missing-file-system-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "fsx"]

# The control's ONTAP file system takes tens of minutes to create and to delete.
_DELETE_BUDGET_S = 2400.0
_CONTROL_WAIT_S = 3000.0

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})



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

# Well formed for FileSystemId, and no file system answers to it.
_ABSENT_FS = "fs-0123456789abcdef0"
_REFUSED = (
    f"File system '{_ABSENT_FS}' does not exist. "
    "(Service: FSx, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _policy_arn_shape(region, account):
    """An FSx snapshot-policy ARN in ``region`` and ``account``."""
    return re.compile(rf"arn:aws[a-z-]*:fsx:{re.escape(region)}:{account}:snapshot-policy/\S+")


def _policy_resource(fs_id, name):
    return {"Type": "AWS::FSx::SnapshotPolicy", "Properties": {
        "FileSystemId": fs_id,
        "Name": name,
        "Schedules": [{"Name": "weekly", "Count": 1}],
    }}


def _template(fs_ref, name, az=None):
    """The policy alone on a literal file system id, or (with ``az``) beside its own ONTAP system."""
    resources = {"Pol": _policy_resource(fs_ref, name)}
    if az is not None:
        resources.update({
            "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.84.0.0/16"}},
            "NetSubnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Net"}, "CidrBlock": "10.84.9.0/24", "AvailabilityZone": az,
            }},
            "Fs": {"Type": "AWS::FSx::FileSystem", "Properties": {
                "FileSystemType": "ONTAP",
                "StorageCapacity": 1024,
                "SubnetIds": [{"Ref": "NetSubnet"}],
                "OntapConfiguration": {
                    "DeploymentType": "SINGLE_AZ_1",
                    "ThroughputCapacity": 128,
                    "PreferredSubnetId": {"Ref": "NetSubnet"},
                    "AutomaticBackupRetentionDays": 0,
                },
            }},
        })
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {"PolArn": {"Value": {"Ref": "Pol"}}} if az is not None else {},
    })


def _zone(ec2):
    names = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert names, "no available Availability Zone in this region"
    return names[0]


def _named(fsx, name, **filters):
    rows = paginate(fsx, "describe_snapshot_policies", "SnapshotPolicies", **filters)
    return [(p["ResourceARN"], p["FileSystemId"], p["Lifecycle"]) for p in rows
            if p.get("Name") == name]


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation snapshot policy naming a file system that does not exist fails and rolls back.

    FSx refuses it by the file system id and lists no such policy, while the same policy on a real
    ONTAP file system deploys and lists.
    """
    cfn = ctx.client("cloudformation")
    fsx = ctx.client("fsx")
    az = _zone(ctx.client("ec2"))
    good_name = ctx.unique_name("sim2real-snappol-ok-")
    bad_name = ctx.unique_name("sim2real-snappol-nofs-")

    # Positive control: the same policy, its FileSystemId a real ONTAP file system.
    good_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-cfnfsx-polok-"),
                           _template({"Ref": "Fs"}, good_name, az))
    status = wait_stack(cfn, good_id, timeout_s=_CONTROL_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cfn, good_id))!r}"
    )
    arn_shape = _policy_arn_shape(ctx.region, ctx.account)
    good_arn = stack_outputs(cfn, good_id)["PolArn"]
    assert arn_shape.fullmatch(good_arn), f"control Ref {good_arn!r} is not a snapshot-policy ARN"
    good = until(lambda: _named(fsx, good_name), lambda r: len(r) == 1 and r[0][2] == "CREATED")
    assert arn_shape.fullmatch(good[0][0]), f"control lists ResourceARN {good[0][0]!r}"
    assert good[0][0] == good_arn, f"control policy lists as {good!r}, Ref {good_arn!r}"

    bad_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-cfnfsx-polbad-"),
                          _template(_ABSENT_FS, bad_name))
    status = wait_stack(cfn, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"stack on a missing file system ended {status!r}"
    rows = validation_rows(cfn, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    got = handler_reason(failed_reason(stack_events(cfn, bad_id), "Pol"), ctx.account, bad_name)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"

    # FSx never created the refused policy: no listing, filtered or whole, carries its name.
    assert _named(fsx, bad_name) == [], f"refused policy is listed: {_named(fsx, bad_name)!r}"
    filtered = paginate(fsx, "describe_snapshot_policies", "SnapshotPolicies",
                        Filters=[{"Name": "file-system-id", "Values": [_ABSENT_FS]}])
    assert filtered == [], f"policies listed under the missing file system: {filtered!r}"
    expect_error(lambda: fsx.describe_file_systems(FileSystemIds=[_ABSENT_FS]),
                 "FileSystemNotFound", f"File system '{_ABSENT_FS}' does not exist.")

    # The control still lists, and deleting its stack removes the policy with its file system.
    assert _named(fsx, good_name) == good, f"control policy now lists {_named(fsx, good_name)!r}"
    delete_stack(cfn, good_id)
    assert _named(fsx, good_name) == [], f"control policy outlived its stack: {_named(fsx, good_name)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
