"""deploy-ec2-instance-image-change-replaces-it-then-terminates-the-old-one."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ec2-instance-image-change-replaces-it-then-terminates-the-old-one"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0

_FULL_IMAGE = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_MINIMAL_IMAGE = "/aws/service/ami-amazon-linux-latest/al2023-ami-minimal-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.nano"
_INSTANCE_ID = re.compile(r"i-[0-9a-f]{8,17}")
_VOLUME_ID = re.compile(r"vol-[0-9a-f]{8,17}")


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; an undeclared ``key`` fails."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks until the stack reaches a status in ``terminal``; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete the stack and raise unless it reaches DELETE_COMPLETE within one deadline."""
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
    """Poll ``fn()`` until ``done(result)`` and return the result; fail past the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """Delete the stack by ``stack_id``, else by ``name``; a name never accepted is a no-op."""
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
    """CreateStack tagged with its own name, its delete registered before the call."""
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


def is_subsequence(want, rows):
    """True when ``want`` occurs in ``rows`` in order (gaps allowed)."""
    it = iter(rows)
    return all(w in it for w in want)


def _expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``; ``undo`` an unexpected success."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


def _zone_for(ec2, instance_type):
    """The first available zone that offers ``instance_type``."""
    offered = {o["Location"] for o in paginate(
        ec2, "describe_instance_type_offerings", "InstanceTypeOfferings",
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {instance_type!r}: offerings {sorted(offered)!r}"
    return zones[0]


def _template():
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {
            "Image": {"Type": "AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>"},
            "Zone": {"Type": "String"},
        },
        "Resources": {
            "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.83.0.0/16"}},
            "Lan": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Net"}, "CidrBlock": "10.83.4.0/24",
                "AvailabilityZone": {"Ref": "Zone"}}},
            "Box": {"Type": "AWS::EC2::Instance", "Properties": {
                "ImageId": {"Ref": "Image"}, "InstanceType": _INSTANCE_TYPE,
                "SubnetId": {"Ref": "Lan"},
                "Tags": [{"Key": "role", "Value": "replaced-on-image-change"}]}},
        },
        "Outputs": {"BoxRef": {"Value": {"Ref": "Box"}}},
    })


def _instance(ec2, instance_id):
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


def _resolved_image(cf, stack_id):
    params = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Parameters"]
    return {p["ParameterKey"]: p.get("ResolvedValue") for p in params}["Image"]


def _state(ec2, instance_id):
    return _instance(ec2, instance_id)["State"]["Name"]


@tags("axis:happy-path", "cap:c2", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A stack update that changes an instance's ImageId runs a new instance, repoints Ref to it,
    then terminates the old one and deletes its root volume, so nothing on the old one survives.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-updating-stacks-update-behaviors.html
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-xsvc-imgswap-")
    zone = _zone_for(ec2, _INSTANCE_TYPE)
    params = [{"ParameterKey": "Image", "ParameterValue": _FULL_IMAGE},
              {"ParameterKey": "Zone", "ParameterValue": zone}]

    stack_id = create_stack(ctx, cf, stack, _template(), Parameters=params)
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"
    old_id = stack_outputs(cf, stack_id)["BoxRef"]
    assert _INSTANCE_ID.fullmatch(old_id), f"Ref is not an instance id: {old_id!r}"
    old_image = _resolved_image(cf, stack_id)
    old = _instance(ec2, old_id)
    assert (old["ImageId"], old["InstanceType"]) == (old_image, _INSTANCE_TYPE), (
        f"first instance runs {(old['ImageId'], old['InstanceType'])!r}, "
        f"expected {(old_image, _INSTANCE_TYPE)!r}")
    roots = [m["Ebs"] for m in old["BlockDeviceMappings"]
             if m["DeviceName"] == old["RootDeviceName"]]
    assert len(roots) == 1, f"root mapping of the first instance: {old['BlockDeviceMappings']!r}"
    assert roots[0]["DeleteOnTermination"] is True, f"root volume mapping {roots[0]!r}"
    old_root = [roots[0]["VolumeId"]]
    assert _VOLUME_ID.fullmatch(old_root[0]), f"root volume id {old_root[0]!r}"

    cf.update_stack(StackName=stack_id, UsePreviousTemplate=True, Parameters=[
        {"ParameterKey": "Image", "ParameterValue": _MINIMAL_IMAGE},
        {"ParameterKey": "Zone", "UsePreviousValue": True}])
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", f"image-changing update ended {status!r}"
    new_id = stack_outputs(cf, stack_id)["BoxRef"]
    assert _INSTANCE_ID.fullmatch(new_id), f"updated Ref is not an instance id: {new_id!r}"
    new_image = _resolved_image(cf, stack_id)
    assert new_image != old_image, f"both image parameters resolved to {new_image!r}"
    assert new_id != old_id, f"Ref kept the same instance id after an ImageId change: {new_id!r}"

    # The replacement runs the new image; Ref names it and the stack's own resource agrees.
    new = until(lambda: _instance(ec2, new_id), lambda i: i["State"]["Name"] == "running")
    assert (new["ImageId"], new["SubnetId"]) == (new_image, old["SubnetId"]), (
        f"replacement runs {(new['ImageId'], new['SubnetId'])!r}, "
        f"expected {(new_image, old['SubnetId'])!r}")
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Box")["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == new_id, f"stack resource names {physical!r}, Ref names {new_id!r}"

    # Create first, then delete: the new id completes before the old id's delete completes.
    rows = [(e.get("PhysicalResourceId"), e["ResourceStatus"])
            for e in stack_events(cf, stack_id) if e["LogicalResourceId"] == "Box"]
    want = [(new_id, "UPDATE_COMPLETE"), (old_id, "DELETE_COMPLETE")]
    assert is_subsequence(want, rows), f"instance events {rows!r} lack the order {want!r}"

    # The old instance is terminated, and its root volume (DeleteOnTermination) is gone with it.
    state = until(lambda: _state(ec2, old_id), lambda s: s == "terminated", timeout_s=300.0)
    assert state == "terminated", f"replaced instance is {state!r}"
    until(lambda: paginate(ec2, "describe_volumes", "Volumes",
                           Filters=[{"Name": "volume-id", "Values": old_root}]),
          lambda v: v == [], timeout_s=300.0)
    refused = ("InvalidVolume.NotFound", f"The volume '{old_root[0]}' does not exist.")
    _expect_error(lambda: ec2.describe_volumes(VolumeIds=old_root), *refused)

    delete_stack(cf, stack_id)
    state = until(lambda: _state(ec2, new_id), lambda s: s == "terminated", timeout_s=300.0)
    assert state == "terminated", f"replacement after stack delete is {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
