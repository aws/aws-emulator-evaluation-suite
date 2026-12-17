"""deploy-fsx-ontap-snapmirror-policy-round-trip-update-and-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-fsx-ontap-snapmirror-policy-round-trip-update-and-delete"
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

_SCHEDULE = "hourly"
_RULES = [{"Label": "daily", "Count": 7}, {"Label": "weekly", "Count": 4}]
_FS_ID = re.compile(r"fs-[0-9a-f]{17}")
_POLICY_ID = re.compile(r"snapmirrorpol-[0-9a-f]{17}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _network():
    """An isolated VPC and one subnet for a single-AZ ONTAP file system; no internet path."""
    return {
        "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.71.0.0/16"}},
        "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"},
            "CidrBlock": "10.71.4.0/24",
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
        }},
        "FileSystem": {"Type": "AWS::FSx::FileSystem", "Properties": {
            "FileSystemType": "ONTAP",
            "StorageCapacity": 1024,
            "SubnetIds": [{"Ref": "Subnet"}],
            "OntapConfiguration": {
                "DeploymentType": "SINGLE_AZ_1",
                "ThroughputCapacity": 128,
                "PreferredSubnetId": {"Ref": "Subnet"},
            },
        }},
    }


def _template(policy_name, throttle_kbps, with_policy=True):
    resources = _network()
    outputs = {"FileSystemRef": {"Value": {"Ref": "FileSystem"}}}
    if with_policy:
        resources["MirrorPolicy"] = {"Type": "AWS::FSx::SnapmirrorPolicy", "Properties": {
            "FileSystemId": {"Ref": "FileSystem"},
            "Name": policy_name,
            "RetentionRules": _RULES,
            "TransferSchedule": _SCHEDULE,
            "NetworkCompressionEnabled": True,
            "ThrottleInKbps": throttle_kbps,
            "Tags": [{"Key": "sim2real-mirror-policy", "Value": policy_name}],
        }}
        outputs.update({
            "PolicyRef": {"Value": {"Ref": "MirrorPolicy"}},
            "PolicyId": {"Value": {"Fn::GetAtt": ["MirrorPolicy", "SnapmirrorPolicyId"]}},
            "PolicyUuid": {"Value": {"Fn::GetAtt": ["MirrorPolicy", "UUID"]}},
        })
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09", "Resources": resources, "Outputs": outputs,
    })


def _policies_on(fsx, fs_id, name):
    """Every SnapMirror policy on ``fs_id`` named ``name``, read through the scope filter."""
    rows = paginate(fsx, "describe_snapmirror_policies", "SnapmirrorPolicies",
                    Filters=[{"Name": "file-system-id", "Values": [fs_id]}])
    return [p for p in rows if p.get("Name") == name]


def _by_id(fsx, policy_id):
    return fsx.describe_snapmirror_policies(SnapmirrorPolicyIds=[policy_id])["SnapmirrorPolicies"]


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's ONTAP SnapMirror policy reads back through FSx with every templated property.

    An in-place update keeps its id, dropping it from the stack removes it while the file system
    still answers, and deleting the stack leaves neither the policy nor the file system.
    """
    cf = ctx.client("cloudformation")
    fsx = ctx.client("fsx")
    stack = ctx.unique_name("sim2real-cfnsmp-rt-")
    policy_name = ctx.unique_name("sim2real_cfnsmp_pol_").replace("-", "_")

    stack_id = create_stack(ctx, cf, stack, _template(policy_name, 2048))
    # An ONTAP file system takes tens of minutes to provision; the stack waits on it.
    status = wait_stack(cf, stack_id, timeout_s=3600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    fs_id = out["FileSystemRef"]
    assert _FS_ID.fullmatch(fs_id), f"file system Ref has shape {fs_id!r}, not fs-<17 hex>"
    partition = stack_id.split(":")[1]

    listed = until(lambda: _policies_on(fsx, fs_id, policy_name),
                   lambda r: len(r) == 1 and r[0].get("Lifecycle") == "CREATED")
    pol = listed[0]
    assert pol["ResourceARN"] == out["PolicyRef"], (
        f"Ref {out['PolicyRef']!r} but the file system lists ARN {pol['ResourceARN']!r}"
    )
    policy_id = pol["SnapmirrorPolicyId"]
    assert _POLICY_ID.fullmatch(policy_id), f"policy id shape {policy_id!r}"
    assert _UUID.fullmatch(pol.get("UUID") or ""), f"policy UUID shape {pol.get('UUID')!r}"
    want_arn = (f"arn:{partition}:fsx:{ctx.region}:{ctx.account}:"
                f"snapmirror-policy/{fs_id}/{policy_id}")
    assert pol["ResourceARN"] == want_arn, (
        f"policy ARN {pol['ResourceARN']!r}, expected snapmirror-policy/<file system>/<policy id>"
    )
    ids = (policy_id, pol.get("UUID"))
    assert ids == (out["PolicyId"], out["PolicyUuid"]), (
        f"FSx id/UUID {ids!r} != GetAtt {(out['PolicyId'], out['PolicyUuid'])!r}"
    )
    got = {k: pol.get(k) for k in ("FileSystemId", "Name", "Scope", "TransferSchedule",
                                   "NetworkCompressionEnabled", "ThrottleInKbps")}
    want = {"FileSystemId": fs_id, "Name": policy_name, "Scope": "FILESYSTEM",
            "TransferSchedule": _SCHEDULE, "NetworkCompressionEnabled": True,
            "ThrottleInKbps": 2048}
    assert got == want, f"policy reads {got!r}, expected {want!r}"
    rules = sorted((r["Label"], r["Count"]) for r in pol.get("RetentionRules", []))
    assert rules == [("daily", 7), ("weekly", 4)], f"retention rules {rules!r}"
    tag_rows = fsx.list_tags_for_resource(ResourceARN=pol["ResourceARN"])["Tags"]
    own_tags = {t["Key"]: t["Value"] for t in tag_rows if not t["Key"].startswith("aws:")}
    assert own_tags == {"sim2real": stack, "sim2real-mirror-policy": policy_name}, (
        f"policy tags {own_tags!r}"
    )

    # A mutable property changes in place: the same policy id and UUID carry the new value.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(policy_name, 4096))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", f"throttle update ended {status!r}"
    after = until(lambda: _by_id(fsx, pol["SnapmirrorPolicyId"]),
                  lambda r: r[0].get("ThrottleInKbps") == 4096)
    same = (after[0].get("UUID"), after[0]["ResourceARN"], after[0].get("Lifecycle"))
    assert same == (pol.get("UUID"), pol["ResourceARN"], "CREATED"), (
        f"after the update the policy reads UUID/ARN/lifecycle {same!r}"
    )

    # Child before parent: dropping the policy deletes it while its file system still answers.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(policy_name, 4096, False))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", f"policy-removing update ended {status!r}"
    gone = ("SnapmirrorPolicyNotFound",
            "Unable to describe SnapMirror policy because the SnapMirror policy is not found")
    until_raises(lambda: _by_id(fsx, pol["SnapmirrorPolicyId"]), timeout_s=300.0)
    expect_error(lambda: _by_id(fsx, pol["SnapmirrorPolicyId"]), *gone)
    remaining = _policies_on(fsx, fs_id, policy_name)
    assert remaining == [], f"the dropped policy is still listed: {remaining!r}"
    fs = fsx.describe_file_systems(FileSystemIds=[fs_id])["FileSystems"][0]
    assert (fs["FileSystemType"], fs["Lifecycle"]) == ("ONTAP", "AVAILABLE"), (
        f"file system reads {(fs['FileSystemType'], fs['Lifecycle'])!r} after the policy drop"
    )

    # The stack delete removes the file system; the policy stays absent by its own read.
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, timeout_s=3600.0)
    assert status == "DELETE_COMPLETE", (
        f"stack delete ended {status!r}: {decisive_rows(stack_events(cf, stack_id))[-6:]!r}"
    )
    until_raises(lambda: fsx.describe_file_systems(FileSystemIds=[fs_id]), timeout_s=600.0)
    expect_error(lambda: fsx.describe_file_systems(FileSystemIds=[fs_id]),
                 "FileSystemNotFound", f"File system '{fs_id}' does not exist.")
    expect_error(lambda: _by_id(fsx, pol["SnapmirrorPolicyId"]), *gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
