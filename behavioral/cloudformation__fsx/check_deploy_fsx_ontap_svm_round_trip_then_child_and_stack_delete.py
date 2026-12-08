"""deploy-fsx-ontap-svm-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-fsx-ontap-svm-round-trip-then-child-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "fsx"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 1700.0  # an ONTAP file system deletes for tens of minutes; within 1800 s cleanup


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId, backing off from 2 s to 60 s, until a status in ``terminal``.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(pause)
        # A file system stack runs for tens of minutes: back off to keep the call count low.
        pause = min(pause * 2, 60.0)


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

_CREATE_TIMEOUT_S = 3000.0  # an ONTAP file system and its SVM provision for tens of minutes
_UPDATE_TIMEOUT_S = 1500.0  # dropping the SVM waits for its deletion


def _template(zone, svm_name, with_svm=True):
    """A minted VPC and subnet holding a single-AZ ONTAP file system, optionally with one SVM."""
    resources = {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.83.0.0/16"}},
        "Sub": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.83.4.0/24", "AvailabilityZone": zone,
        }},
        "Ontap": {"Type": "AWS::FSx::FileSystem", "Properties": {
            "FileSystemType": "ONTAP",
            "StorageCapacity": 1024,
            "StorageType": "SSD",
            "SubnetIds": [{"Ref": "Sub"}],
            "OntapConfiguration": {
                "DeploymentType": "SINGLE_AZ_1",
                "ThroughputCapacity": 128,
                "PreferredSubnetId": {"Ref": "Sub"},
            },
        }},
    }
    outputs = {"FsRef": {"Value": {"Ref": "Ontap"}}}
    if with_svm:
        resources["Svm"] = {"Type": "AWS::FSx::StorageVirtualMachine", "Properties": {
            "FileSystemId": {"Ref": "Ontap"},
            "Name": svm_name,
            "Tags": [{"Key": "sim2real-svm", "Value": svm_name}],
        }}
        outputs.update({
            "SvmRef": {"Value": {"Ref": "Svm"}},
            "SvmArn": {"Value": {"Fn::GetAtt": ["Svm", "ResourceARN"]}},
            "SvmUuid": {"Value": {"Fn::GetAtt": ["Svm", "UUID"]}},
            "SvmIdAttr": {"Value": {"Fn::GetAtt": ["Svm", "StorageVirtualMachineId"]}},
        })
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09", "Resources": resources, "Outputs": outputs,
    })


def _zone(ec2):
    """The available zone with the lowest zone id, so the choice is stable per account."""
    zones = [z for z in ec2.describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                 {"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    assert zones, "the Region lists no available zone"
    return min(zones, key=lambda z: z["ZoneId"])["ZoneName"]


def _svms_on(fsx, fs_id):
    return paginate(fsx, "describe_storage_virtual_machines", "StorageVirtualMachines",
                    Filters=[{"Name": "file-system-id", "Values": [fs_id]}])


def _user_tags(fsx, arn):
    """Tags on ``arn`` outside the reserved ``aws:`` namespace, as a dict."""
    tags_ = paginate(fsx, "list_tags_for_resource", "Tags", ResourceARN=arn)
    return {t["Key"]: t["Value"] for t in tags_ if not t["Key"].startswith("aws:")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack ONTAP SVM reads back through FSx with its name, parent, ARN, UUID and template tag.

    Dropping it in an update leaves FSx reporting it absent while the file system still answers;
    deleting the stack then removes the file system.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-fsx-storagevirtualmachine.html
    """
    cf = ctx.client("cloudformation")
    fsx = ctx.client("fsx")
    zone = _zone(ctx.client("ec2"))
    stack = ctx.unique_name("sim2real-cfnsvm-")
    svm_name = ctx.unique_name("sim2real-svm-")

    stack_id = create_stack(ctx, cf, stack, _template(zone, svm_name),
                            TimeoutInMinutes=int(_CREATE_TIMEOUT_S // 60))
    status = wait_stack(cf, stack_id, timeout_s=_CREATE_TIMEOUT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    fs_id, svm_id = out["FsRef"], out["SvmRef"]
    # FSx's id shapes: fs- and 8 to 18 hex digits; svm- and exactly 17 hex digits.
    assert re.fullmatch(r"fs-[0-9a-f]{8,18}", fs_id), f"Ref of the file system {fs_id!r}"
    assert re.fullmatch(r"svm-[0-9a-f]{17}", svm_id), f"Ref of the SVM {svm_id!r}"
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:fsx:{ctx.region}:{ctx.account}:storage-virtual-machine/{fs_id}/{svm_id}"

    # Ref against an independent read: every SVM FSx lists on the stack's file system.
    listed = until(lambda: _svms_on(fsx, fs_id), bool)
    assert [s["StorageVirtualMachineId"] for s in listed] == [svm_id], (
        f"SVMs on the file system {[s.get('StorageVirtualMachineId') for s in listed]!r}, "
        f"expected only the Ref {svm_id!r}"
    )
    svm = listed[0]
    got = {k: svm.get(k) for k in ("Name", "FileSystemId", "Lifecycle", "Subtype")}
    want = {"Name": svm_name, "FileSystemId": fs_id, "Lifecycle": "CREATED", "Subtype": "DEFAULT"}
    assert got == want, f"FSx reads the SVM as {got!r}, expected {want!r}"
    assert (out["SvmArn"], svm.get("ResourceARN")) == (arn, arn), (
        f"GetAtt ResourceARN {out['SvmArn']!r}, FSx ResourceARN {svm.get('ResourceARN')!r}, "
        f"expected {arn!r}"
    )
    assert out["SvmIdAttr"] == svm_id, f"GetAtt StorageVirtualMachineId {out['SvmIdAttr']!r}"
    assert out["SvmUuid"] == svm.get("UUID") and len(out["SvmUuid"]) == 36, (
        f"GetAtt UUID {out['SvmUuid']!r}, FSx UUID {svm.get('UUID')!r}"
    )
    svm_tags = _user_tags(fsx, arn)
    assert svm_tags.get("sim2real-svm") == svm_name, f"SVM tags {svm_tags!r} lack the template tag"

    # Child before parent: an update that drops only the SVM deletes it; the file system remains.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(zone, svm_name, with_svm=False))
    status = wait_stack(cf, stack_id, timeout_s=_UPDATE_TIMEOUT_S)
    assert status == "UPDATE_COMPLETE", (
        f"SVM-dropping update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    read = lambda: fsx.describe_storage_virtual_machines(StorageVirtualMachineIds=[svm_id])  # noqa: E731
    svm_gone = ("StorageVirtualMachineNotFound", f"Storage virtual machine '{svm_id}' does not exist.")
    until_raises(read)
    expect_error(read, *svm_gone)
    remaining = _svms_on(fsx, fs_id)
    assert remaining == [], f"SVMs still listed on the file system: {remaining!r}"
    fs = fsx.describe_file_systems(FileSystemIds=[fs_id])["FileSystems"]
    assert [(f["FileSystemId"], f["Lifecycle"]) for f in fs] == [(fs_id, "AVAILABLE")], (
        f"the parent file system reads {[(f.get('FileSystemId'), f.get('Lifecycle')) for f in fs]!r}"
    )

    delete_stack(cf, stack_id)
    fs_read = lambda: fsx.describe_file_systems(FileSystemIds=[fs_id])  # noqa: E731
    until_raises(fs_read)
    fs_gone = ("FileSystemNotFound", f"File system '{fs_id}' does not exist.")
    expect_error(fs_read, *fs_gone)
    expect_error(read, *svm_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
