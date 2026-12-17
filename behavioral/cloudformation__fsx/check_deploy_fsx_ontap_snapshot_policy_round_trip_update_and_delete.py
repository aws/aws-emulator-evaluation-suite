"""deploy-fsx-ontap-snapshot-policy-round-trip-update-and-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-fsx-ontap-snapshot-policy-round-trip-update-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "fsx"]

# An ONTAP file system takes tens of minutes to create and to delete.
_DELETE_BUDGET_S = 2400.0
_ONTAP_WAIT_S = 3000.0

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})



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

_POLICY_GONE = ("SnapshotPolicyNotFound",
                "Unable to describe snapshot policy because the snapshot policy is not found")
_SCHEDULES = [
    {"Name": "daily", "Count": 2, "Prefix": "daily", "SnapmirrorLabel": "daily"},
    {"Name": "hourly", "Count": 4, "Prefix": "hourly", "SnapmirrorLabel": "hourly"},
]
# ONTAP's built-in schedules carry their own name as prefix and refuse any other.
_SCHEDULE_KEYS = ("Name", "Count", "Prefix", "SnapmirrorLabel")
# Identifier shapes FSx assigns (the model's SnapshotPolicyId pattern; a 17-hex file system id).
_FS_ID = re.compile(r"fs-[0-9a-f]{17}")
_POLICY_ID = re.compile(r"snapshotpol-[0-9a-f]{17}")
_FS_GONE = ("FileSystemNotFound", "File system '<fs>' does not exist.")


def _policy_arn_shape(region, account):
    """An FSx snapshot-policy ARN in ``region`` and ``account``."""
    return re.compile(rf"arn:aws[a-z-]*:fsx:{re.escape(region)}:{account}:snapshot-policy/\S+")


def _ontap_template(az, policy_name, *, enabled=True, label="first", with_policy=True):
    """A private VPC and subnet holding a single-AZ ONTAP file system and, optionally, its policy."""
    resources = {
        "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.83.0.0/16"}},
        "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.83.4.0/24", "AvailabilityZone": az,
        }},
        "Ontap": {"Type": "AWS::FSx::FileSystem", "Properties": {
            "FileSystemType": "ONTAP",
            "StorageCapacity": 1024,
            "StorageType": "SSD",
            "SubnetIds": [{"Ref": "Subnet"}],
            "OntapConfiguration": {
                "DeploymentType": "SINGLE_AZ_1",
                "ThroughputCapacity": 128,
                "PreferredSubnetId": {"Ref": "Subnet"},
                "AutomaticBackupRetentionDays": 0,
            },
        }},
    }
    outputs = {"FileSystemRef": {"Value": {"Ref": "Ontap"}}}
    if with_policy:
        resources["SnapPolicy"] = {"Type": "AWS::FSx::SnapshotPolicy", "Properties": {
            "FileSystemId": {"Ref": "Ontap"},
            "Name": policy_name,
            "Enabled": enabled,
            "Schedules": _SCHEDULES,
            "Tags": [{"Key": "sim2real-policy-label", "Value": label}],
        }}
        outputs.update({
            "PolicyRef": {"Value": {"Ref": "SnapPolicy"}},
            "PolicyId": {"Value": {"Fn::GetAtt": ["SnapPolicy", "SnapshotPolicyId"]}},
            "PolicyScope": {"Value": {"Fn::GetAtt": ["SnapPolicy", "Scope"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _first_zone(ec2):
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "no available Availability Zone in this region"
    return zones[0]


def _policies_on(fsx, fs_id, name):
    """Every snapshot policy named ``name`` that a file-system-id filtered listing returns."""
    listed = paginate(fsx, "describe_snapshot_policies", "SnapshotPolicies",
                      Filters=[{"Name": "file-system-id", "Values": [fs_id]}])
    return [p for p in listed if p.get("Name") == name]


def _schedules(policy):
    return sorted(({k: s.get(k) for k in _SCHEDULE_KEYS} for s in policy.get("Schedules", [])),
                  key=lambda s: s["Name"])


def _own_tags(fsx, arn):
    tags_ = paginate(fsx, "list_tags_for_resource", "Tags", ResourceARN=arn)
    return {t["Key"]: t["Value"] for t in tags_ if not t["Key"].startswith("aws:")}


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation ONTAP snapshot policy reads back through FSx with its schedules and tags.

    An in-place update disables and retags the same policy; dropping it, then the stack, leaves
    FSx reporting the policy not found, and the file system gone after the stack delete.
    """
    cfn = ctx.client("cloudformation")
    fsx = ctx.client("fsx")
    az = _first_zone(ctx.client("ec2"))
    stack = ctx.unique_name("sim2real-cfnfsx-snappol-")
    policy_name = ctx.unique_name("sim2real-snappol-")

    stack_id = create_stack(ctx, cfn, stack, _ontap_template(az, policy_name))
    status = wait_stack(cfn, stack_id, timeout_s=_ONTAP_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    out = stack_outputs(cfn, stack_id)
    fs_id = out["FileSystemRef"]
    assert _FS_ID.fullmatch(fs_id), f"file system Ref {fs_id!r} is not an FSx file system id"
    assert _POLICY_ID.fullmatch(out["PolicyId"]), (
        f"SnapshotPolicyId GetAtt {out['PolicyId']!r} is not a snapshot policy id"
    )
    assert _policy_arn_shape(ctx.region, ctx.account).fullmatch(out["PolicyRef"]), (
        f"policy Ref {out['PolicyRef']!r} is not this account's snapshot-policy ARN"
    )

    # Ref against the file-system-filtered listing by the declared name, polled until it settles.
    listed = until(lambda: _policies_on(fsx, fs_id, policy_name),
                   lambda ps: len(ps) == 1 and ps[0].get("Lifecycle") == "CREATED")
    policy = listed[0]
    assert policy["ResourceARN"] == out["PolicyRef"], (
        f"listed ARN {policy['ResourceARN']!r} != Ref {out['PolicyRef']!r}"
    )
    assert (out["PolicyId"], out["PolicyScope"]) == (policy["SnapshotPolicyId"], policy["Scope"]), (
        f"GetAtt id/scope {(out['PolicyId'], out['PolicyScope'])!r} != FSx "
        f"{(policy['SnapshotPolicyId'], policy['Scope'])!r}"
    )
    got = (policy["FileSystemId"], policy["Scope"], policy["Enabled"], _schedules(policy))
    assert got == (fs_id, "FILESYSTEM", True, _SCHEDULES), f"policy reads {got!r}"
    want_tags = {"sim2real": stack, "sim2real-policy-label": "first"}
    seen = until(lambda: _own_tags(fsx, policy["ResourceARN"]), lambda t: t == want_tags)
    assert seen == want_tags, f"policy tags {seen!r}"

    # Enabled and Tags update without interruption: the same policy id carries both changes.
    cfn.update_stack(StackName=stack_id,
                     TemplateBody=_ontap_template(az, policy_name, enabled=False, label="second"))
    status = wait_stack(cfn, stack_id, timeout_s=_ONTAP_WAIT_S)
    assert status == "UPDATE_COMPLETE", f"disabling update ended {status!r}"
    assert stack_outputs(cfn, stack_id)["PolicyId"] == policy["SnapshotPolicyId"], (
        "the in-place update replaced the snapshot policy"
    )
    def by_id():
        return fsx.describe_snapshot_policies(
            SnapshotPolicyIds=[policy["SnapshotPolicyId"]])["SnapshotPolicies"]

    after = until(by_id, lambda ps: len(ps) == 1 and ps[0].get("Enabled") is False)
    assert (after[0]["Name"], _schedules(after[0])) == (policy_name, _SCHEDULES), (
        f"disabled policy reads {after[0]!r}"
    )
    want_tags = {"sim2real": stack, "sim2real-policy-label": "second"}
    seen = until(lambda: _own_tags(fsx, policy["ResourceARN"]), lambda t: t == want_tags)
    assert seen == want_tags, f"retagged policy tags {seen!r}"

    # Child before parent: dropping the policy deletes it while its file system still answers.
    cfn.update_stack(StackName=stack_id,
                     TemplateBody=_ontap_template(az, policy_name, with_policy=False))
    status = wait_stack(cfn, stack_id, timeout_s=_ONTAP_WAIT_S)
    assert status == "UPDATE_COMPLETE", f"policy-dropping update ended {status!r}"
    until_raises(by_id, timeout_s=300.0)
    expect_error(by_id, *_POLICY_GONE)
    remaining = until(lambda: _policies_on(fsx, fs_id, policy_name), lambda ps: ps == [])
    assert remaining == [], f"dropped policy still listed: {remaining!r}"
    fs = fsx.describe_file_systems(FileSystemIds=[fs_id])["FileSystems"]
    assert [(f["FileSystemId"], f["Lifecycle"]) for f in fs] == [(fs_id, "AVAILABLE")], (
        f"file system after the policy drop reads {fs!r}"
    )

    delete_stack(cfn, stack_id)
    expect_error(by_id, *_POLICY_GONE)
    until_raises(lambda: fsx.describe_file_systems(FileSystemIds=[fs_id]), timeout_s=900.0)
    # The refusal names the run's own file system id; it is masked so the message graded is fixed.
    try:
        gone = fsx.describe_file_systems(FileSystemIds=[fs_id])
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), (err.get("Message") or "").replace(fs_id, "<fs>"))
        assert got == _FS_GONE, f"expected {_FS_GONE!r}, got {got!r}"
    else:
        raise AssertionError(f"deleted file system still answers: {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
