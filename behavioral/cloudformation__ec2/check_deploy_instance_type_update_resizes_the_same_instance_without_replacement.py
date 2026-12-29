"""deploy-instance-type-update-resizes-the-same-instance-without-replacement."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-instance-type-update-resizes-the-same-instance-without-replacement"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_ROLLBACK_FAILED", "UPDATE_FAILED",
})
_SMALL, _NEXT = "t3.micro", "t3.small"

_TEMPLATE = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {
        "Size": {"Type": "String"},
        "Zone": {"Type": "AWS::EC2::AvailabilityZone::Name"},
        "Image": {"Type": "AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>",
                  "Default": "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"},
    },
    "Resources": {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.83.0.0/24"}},
        "Lan": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.83.0.0/26",
            "AvailabilityZone": {"Ref": "Zone"},
        }},
        "Box": {"Type": "AWS::EC2::Instance", "Properties": {
            "ImageId": {"Ref": "Image"}, "InstanceType": {"Ref": "Size"},
            "SubnetId": {"Ref": "Lan"},
        }},
    },
    "Outputs": {"BoxId": {"Value": {"Ref": "Box"}}},
})


def _wait(cf, stack_id: str, done, budget_s: float) -> str:
    """Read the stack every 2 s until its status is in ``done``; raise past the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in done:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _tear_down(cf, box: dict) -> None:
    """Delete the stack by id to DELETE_COMPLETE (its instance terminated); raise otherwise."""
    if "id" not in box:
        return
    status = cf.describe_stacks(StackName=box["id"])["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        _wait(cf, box["id"], _SETTLED, 600.0)
    cf.delete_stack(StackName=box["id"])
    final = _wait(cf, box["id"], {"DELETE_COMPLETE", "DELETE_FAILED"}, 600.0)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _zone(ec2) -> str:
    """An available zone offering both instance types."""
    offered = None
    for size in (_SMALL, _NEXT):
        here = {o["Location"] for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [size]}])["InstanceTypeOfferings"]}
        offered = here if offered is None else offered & here
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers both {_SMALL} and {_NEXT}"
    return usable[0]


def _instance(ec2, instance_id: str) -> dict:
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


def _params(size: str, zone: str) -> list:
    return [{"ParameterKey": "Size", "ParameterValue": size},
            {"ParameterKey": "Zone", "ParameterValue": zone},
            {"ParameterKey": "Image", "UsePreviousValue": True}]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A stack update that changes an EC2 instance's type resizes that same instance in place.

    The change set proposes a Modify whose replacement is Conditional; after the update EC2 serves
    the same instance id, now running as the new type, and deleting the stack terminates it.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-instance.html
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    zone = _zone(ec2)
    name = ctx.unique_name("sim2real-xsvc-resize-")

    box: dict = {}
    ctx.on_cleanup(lambda: _tear_down(cf, box))
    box["id"] = cf.create_stack(
        StackName=name, TemplateBody=_TEMPLATE,
        Parameters=[{"ParameterKey": "Size", "ParameterValue": _SMALL},
                    {"ParameterKey": "Zone", "ParameterValue": zone}],
        Tags=[{"Key": "sim2real", "Value": name}],
    )["StackId"]
    status = _wait(cf, box["id"], _SETTLED, 600.0)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"
    first = cf.describe_stack_resource(StackName=box["id"], LogicalResourceId="Box")
    instance_id = first["StackResourceDetail"]["PhysicalResourceId"]
    before = _instance(ec2, instance_id)
    assert (before["InstanceType"], before["State"]["Name"]) == (_SMALL, "running"), (
        f"created instance is {(before['InstanceType'], before['State']['Name'])!r}")

    # The update, proposed first: only the instance changes, by Modify. Replacement reads
    # Conditional because it rests on the two types' compatibility, which the update decides.
    proposal = cf.create_change_set(
        StackName=box["id"], ChangeSetName="sim2real-resize", ChangeSetType="UPDATE",
        UsePreviousTemplate=True, Parameters=_params(_NEXT, zone),
    )["Id"]
    deadline = time.monotonic() + 180.0
    while True:
        cs = cf.describe_change_set(ChangeSetName=proposal)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r}")
        time.sleep(2)
    assert cs["Status"] == "CREATE_COMPLETE", f"update change set ended {cs['Status']!r}"
    changes = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
                c["ResourceChange"].get("Replacement"))
               for c in cs["Changes"]]
    assert changes == [("Box", "Modify", "Conditional")], f"proposed changes {changes!r}"

    cf.execute_change_set(ChangeSetName=proposal)
    status = _wait(cf, box["id"], _SETTLED, 900.0)
    assert status == "UPDATE_COMPLETE", f"update ended {status!r}"

    after = cf.describe_stack_resource(StackName=box["id"], LogicalResourceId="Box")
    assert after["StackResourceDetail"]["PhysicalResourceId"] == instance_id, (
        "the stack now names a different instance")
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cf.describe_stacks(StackName=box["id"])["Stacks"][0]["Outputs"]}
    assert outputs["BoxId"] == instance_id, "the stack's Ref names a different instance"
    resized = _instance(ec2, instance_id)
    got = (resized["InstanceType"], resized["State"]["Name"], resized["SubnetId"],
           resized["LaunchTime"] >= before["LaunchTime"])
    assert got == (_NEXT, "running", before["SubnetId"], True), f"after the update: {got[:2]!r}"
    owned = ec2.describe_instances(Filters=[
        {"Name": "tag:aws:cloudformation:stack-id", "Values": [box["id"]]},
        {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]},
    ])["Reservations"]
    ids = sorted(i["InstanceId"] for r in owned for i in r["Instances"])
    assert ids == [instance_id], f"the stack holds {len(ids)} live instance(s), expected 1"

    _tear_down(cf, box)
    gone = _instance(ec2, instance_id)["State"]["Name"]
    assert gone == "terminated", f"after the stack delete the instance is {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
