"""deploy-s3files-mounttarget-ipv4-address-change-replacement-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-s3files-mounttarget-ipv4-address-change-replacement-rejected"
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

_GONE = ("ResourceNotFoundException", "Mount target does not exist.")


def _doc(marker: str, bucket: str, host: str, guard: str) -> str:
    """A file system on its own bucket and role, a VPC, one subnet, two security groups and
    an IPv4 mount target in that subnet at host ``host``, guarded by ``guard``."""
    label = [{"Key": "sim2real-mount-case", "Value": marker}]
    arn = {"Fn::GetAtt": ["Store", "Arn"]}
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "elasticfilesystem.amazonaws.com"}}]}
    access = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "s3:*",
        "Resource": [arn, {"Fn::Join": ["", [arn, "/*"]]}]}]}
    resources = {
        "Store": {"Type": "AWS::S3::Bucket", "Properties": {
            "BucketName": bucket, "Tags": label,
            "VersioningConfiguration": {"Status": "Enabled"}}},
        "Access": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": trust, "Tags": label,
            "Policies": [{"PolicyName": "store-access", "PolicyDocument": access}]}},
        "Files": {"Type": "AWS::S3Files::FileSystem", "Properties": {
            "Bucket": arn, "Tags": label, "RoleArn": {"Fn::GetAtt": ["Access", "Arn"]}}},
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.42.0.0/16", "Tags": label}},
        "Lan": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.42.1.0/24", "Tags": label,
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
    }
    for lid in ("GuardA", "GuardB"):
        resources[lid] = {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": f"sim2real mount target {lid}", "VpcId": {"Ref": "Net"},
            "Tags": label}}
    resources["Mount"] = {"Type": "AWS::S3Files::MountTarget", "Properties": {
        "FileSystemId": {"Fn::GetAtt": ["Files", "FileSystemId"]},
        "SubnetId": {"Ref": "Lan"},
        "Ipv4Address": f"10.42.1.{host}",
        "SecurityGroups": [{"Fn::GetAtt": [guard, "GroupId"]}]}}
    outputs = {
        "Mount": {"Value": {"Ref": "Mount"}},
        "Id": {"Value": {"Fn::GetAtt": ["Files", "FileSystemId"]}},
        "Zone": {"Value": {"Fn::GetAtt": ["Lan", "AvailabilityZone"]}},
        "GuardA": {"Value": {"Fn::GetAtt": ["GuardA", "GroupId"]}},
        "GuardB": {"Value": {"Fn::GetAtt": ["GuardB", "GroupId"]}},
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


def _mounts(s3files, fs_id: str) -> list:
    return sorted(m["mountTargetId"] for m in
                  paginate(s3files, "list_mount_targets", "mountTargets", fileSystemId=fs_id))


def _update_rows(cf, stack_id: str, stack: str, nth: int) -> list:
    """Decisive event rows of the stack's ``nth`` update (0-based), oldest first."""
    events = stack_events(cf, stack_id)
    began = [i for i, e in enumerate(events) if e["LogicalResourceId"] == stack
             and e["ResourceStatus"] == "UPDATE_IN_PROGRESS"]
    assert len(began) == nth + 1, f"expected {nth + 1} stack updates, saw {len(began)}"
    return decisive_rows(events[began[nth]:])


def _handler_refusal(cf, stack_id: str, stack: str, nth: int, logical_id: str) -> tuple:
    """(handler error code, resource type, conflicting identifier) that ``logical_id``'s first
    UPDATE_FAILED in the stack's ``nth`` update reports; a reason of another form fails."""
    events = stack_events(cf, stack_id)
    began = [i for i, e in enumerate(events) if e["LogicalResourceId"] == stack
             and e["ResourceStatus"] == "UPDATE_IN_PROGRESS"]
    reasons = [e.get("ResourceStatusReason", "") for e in events[began[nth]:]
               if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == "UPDATE_FAILED"]
    assert reasons, f"{logical_id} has no UPDATE_FAILED event"
    found = re.fullmatch(r'Resource handler returned message: "(.*)" \(RequestToken: '
                         r'[0-9a-f-]+, HandlerErrorCode: (\w+)\)', reasons[0], re.S)
    assert found, f"{logical_id} failed without a handler refusal: {reasons[0]!r}"
    named = re.fullmatch(r"Resource of type '([^']+)' with identifier '(.*)' already exists\.",
                         found[1], re.S)
    assert named, f"{logical_id} was refused for a reason other than a conflict: {reasons[0]!r}"
    return found[2], named[1], named[2]


def _ids_shaped(outputs: dict) -> None:
    """The exported mount target and file system ids carry their S3 Files shapes."""
    assert re.fullmatch(r"fsmt-[0-9a-f]{17,40}", outputs["Mount"]), (
        f"mount target id {outputs['Mount']!r} is not fsmt-<hex>")
    assert re.fullmatch(r"fs-[0-9a-f]{17,40}", outputs["Id"]), (
        f"file system id {outputs['Id']!r} is not fs-<hex>")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """Changing Ipv4Address on a CloudFormation AWS::S3Files::MountTarget plans a replacement,
    and the replacement in the same subnet is refused and rolled back, leaving the original
    mount target at its address; a security group change updates it in place.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-s3files-mounttarget.html
    """
    s3files = ctx.client("s3files")
    cf = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-s3fmt4-")
    bucket = ctx.unique_name("sim2real-s3fmt4-").lower()[:63]

    stack_id = create_stack(ctx, cf, stack, _doc(stack, bucket, "20", "GuardA"),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    first = stack_outputs(cf, stack_id)
    _ids_shaped(first)
    mt_id = first["Mount"]
    listed = until(lambda: _mounts(s3files, first["Id"]), lambda ids: ids == [mt_id])
    mt = s3files.get_mount_target(mountTargetId=listed[0])
    got = (mt["ipv4Address"], mt["securityGroups"], mt["status"])
    want = ("10.42.1.20", [first["GuardA"]], "available")
    assert got == want, f"mount target reads {got!r}, expected {want!r}"

    # Control: a security group change is planned in place and keeps the same mount target.
    plan = _preview(cf, stack_id, _doc(stack, bucket, "20", "GuardB"), "sim2real-guard")
    assert plan["Status"] == "CREATE_COMPLETE", f"change set {plan['Status']!r}"
    got = _planned(plan, "Mount")
    want = ("Modify", "False", mt_id, [("SecurityGroups", "Never")])
    assert got == want, f"planned guard change {got!r}, expected {want!r}"
    cf.execute_change_set(ChangeSetName=plan["ChangeSetId"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"guard update ended {status!r}"
    moved = until(lambda: s3files.get_mount_target(mountTargetId=mt_id),
                  lambda m: m["securityGroups"] == [first["GuardB"]])
    assert moved["mountTargetId"] == mt_id, f"guard update moved to {moved['mountTargetId']!r}"

    plan = _preview(cf, stack_id, _doc(stack, bucket, "21", "GuardB"), "sim2real-readdress")
    assert plan["Status"] == "CREATE_COMPLETE", f"change set {plan['Status']!r}"
    got = _planned(plan, "Mount")
    want = ("Modify", "True", mt_id, [("Ipv4Address", "Always")])
    assert got == want, f"planned address change {got!r}, expected {want!r}"
    cf.execute_change_set(ChangeSetName=plan["ChangeSetId"])
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    rows = _update_rows(cf, stack_id, stack, 1)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"address update ended {status!r}: {rows!r}"
    mount_rows = [r for r in rows if r[0] == "Mount"]
    assert mount_rows[:1] == [("Mount", "UPDATE_FAILED")], f"address update rows {rows!r}"
    # The replacement is created first, into the Availability Zone the original still holds.
    got = _handler_refusal(cf, stack_id, stack, 1, "Mount")
    want = ("AlreadyExists", "AWS::S3Files::MountTarget",
            f"Mount target already exists in availability zone: {first['Zone']}")
    assert got == want, f"the replacement was refused with {got!r}, expected {want!r}"
    touched = sorted({r[0] for r in rows} - {stack})
    assert touched == ["Mount"], f"the address update touched {touched!r}: {rows!r}"

    # The one mount target the Availability Zone holds is the original, at its original address.
    listed = until(lambda: _mounts(s3files, first["Id"]), lambda ids: ids == [mt_id])
    after = s3files.get_mount_target(mountTargetId=listed[0])
    got = (after["ipv4Address"], after["securityGroups"], after["status"])
    want = ("10.42.1.20", [first["GuardB"]], "available")
    assert got == want, f"after the refused replacement the mount target reads {got!r}"
    assert stack_outputs(cf, stack_id)["Mount"] == mt_id, "the stack's mount target Ref moved"

    delete_stack(cf, stack_id)
    until_raises(lambda: s3files.get_mount_target(mountTargetId=mt_id), timeout_s=300.0)
    expect_error(lambda: s3files.get_mount_target(mountTargetId=mt_id), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
