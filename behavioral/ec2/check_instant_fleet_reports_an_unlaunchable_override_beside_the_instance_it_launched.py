"""instant-fleet-reports-an-unlaunchable-override-beside-the-instance-it-launched."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instant-fleet-reports-an-unlaunchable-override-beside-the-instance-it-launched"
GROUP = "fleet"
SERVICES = ["ec2"]

_X86_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_GOOD_TYPE = "t3.micro"
_ARM_TYPE = "t4g.micro"


def _poll(read, done, what, budget_s):
    """Call ``read`` until ``done`` holds for its answer; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _instance_states(ec2, ids):
    """Instance id to state name, dropping ids EC2 does not know yet."""
    try:
        pages = ec2.get_paginator("describe_instances").paginate(InstanceIds=list(ids))
        return {
            i["InstanceId"]: i["State"]["Name"]
            for page in pages
            for r in page["Reservations"]
            for i in r["Instances"]
        }
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return {}
        raise


def _fleet_instance_ids(ec2, fleet_id):
    """Every instance id EC2 tags with this fleet's id."""
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:aws:ec2:fleet-id", "Values": [fleet_id]}]
    )
    return {
        i["InstanceId"]: i["InstanceType"]
        for page in pages
        for r in page["Reservations"]
        for i in r["Instances"]
    }


def _delete_fleet_and_instances(ec2, fleet_id, launched, budget_s=600.0):
    """Delete the fleet with its instances, then wait for every one it launched to terminate."""
    answer = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=True)
    if answer.get("UnsuccessfulFleetDeletions"):
        fleets = ec2.describe_fleets(FleetIds=[fleet_id])["Fleets"]
        if any(not f["FleetState"].startswith("deleted") for f in fleets):
            raise AssertionError(f"fleet deletion refused: {answer['UnsuccessfulFleetDeletions']!r}")
    ids = set(launched) | set(_fleet_instance_ids(ec2, fleet_id))
    if not ids:
        return
    left = [i for i, s in _instance_states(ec2, ids).items() if s != "terminated"]
    if left:
        ec2.terminate_instances(InstanceIds=left)
    _poll(
        lambda: _instance_states(ec2, ids),
        lambda states: all(s == "terminated" for s in states.values()),
        "termination of the fleet's instances",
        budget_s,
    )


def _delete_launch_template(ec2, template_id):
    try:
        ec2.delete_launch_template(LaunchTemplateId=template_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
            raise


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """An instant fleet launches what it can and answers, in the same response, an error for the
    override it could not launch, here an arm64 type paired with an x86_64 image.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instant-fleet.html
    """
    ec2 = ctx.client("ec2")
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    net = ctx.network()

    ami = ctx.client("ssm").get_parameter(Name=_X86_AMI_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"public parameter gave no AMI id: {ami!r}"
    image = ec2.describe_images(ImageIds=[ami])["Images"][0]
    assert image["Architecture"] == "x86_64", f"image architecture is {image['Architecture']!r}"

    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_GOOD_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_GOOD_TYPE}: {net.availability_zones!r}"
    subnet = net.subnets[zones[0]]

    run_tag = ctx.unique_name("sim2real-fleet-")
    tag = [{"Key": "sim2real", "Value": run_tag}]
    template = ec2.create_launch_template(
        LaunchTemplateName=run_tag,
        LaunchTemplateData={
            "ImageId": ami,
            "TagSpecifications": [
                {"ResourceType": "instance", "Tags": tag},
                {"ResourceType": "volume", "Tags": tag},
            ],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tag}],
    )["LaunchTemplate"]
    template_id = template["LaunchTemplateId"]
    ctx.on_cleanup(lambda tid=template_id: _delete_launch_template(ec2, tid))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), f"template id {template_id!r}"

    answer = ec2.create_fleet(
        Type="instant",
        TargetCapacitySpecification={
            "TotalTargetCapacity": 1,
            "DefaultTargetCapacityType": "on-demand",
        },
        OnDemandOptions={"AllocationStrategy": "prioritized"},
        LaunchTemplateConfigs=[
            {
                "LaunchTemplateSpecification": {"LaunchTemplateId": template_id, "Version": "$Latest"},
                "Overrides": [
                    {"InstanceType": _ARM_TYPE, "SubnetId": subnet, "Priority": 0.0},
                    {"InstanceType": _GOOD_TYPE, "SubnetId": subnet, "Priority": 1.0},
                ],
            }
        ],
        TagSpecifications=[{"ResourceType": "fleet", "Tags": tag}],
    )
    fleet_id = answer["FleetId"]
    launched = [i for entry in answer.get("Instances", []) for i in entry.get("InstanceIds", [])]
    ctx.on_cleanup(
        lambda fid=fleet_id, ids=tuple(launched): _delete_fleet_and_instances(ec2, fid, ids),
        holds_earlier=True,
    )
    assert re.fullmatch(r"fleet-[0-9a-f-]{36}", fleet_id), f"fleet id {fleet_id!r}"

    entries = answer["Instances"]
    assert len(entries) == 1 and len(entries[0]["InstanceIds"]) == 1, (
        f"expected one launched entry holding one instance, got {entries!r}"
    )
    got = entries[0]
    assert got["InstanceType"] == _GOOD_TYPE, f"launched type {got['InstanceType']!r}"
    assert got["LaunchTemplateAndOverrides"]["Overrides"]["InstanceType"] == _GOOD_TYPE, (
        f"launched entry names override {got['LaunchTemplateAndOverrides']!r}"
    )
    instance_id = got["InstanceIds"][0]
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), f"instance id {instance_id!r}"

    errors = answer["Errors"]
    by_type = {e["LaunchTemplateAndOverrides"]["Overrides"]["InstanceType"]: e for e in errors}
    assert set(by_type) == {_ARM_TYPE}, (
        f"errors must name only the {_ARM_TYPE} override, got {errors!r}"
    )
    failure = by_type[_ARM_TYPE]
    assert failure["ErrorCode"] == "InvalidParameterValue", (
        f"error code for the {_ARM_TYPE} override was {failure['ErrorCode']!r}"
    )
    expected = (
        f"The architecture 'arm64' of the specified instance type does not match the "
        f"architecture 'x86_64' of the specified AMI. Specify an instance type and an AMI that "
        f"have matching architectures, and try again. You can use 'describe-instance-types' or "
        f"'describe-images' to discover the architecture of the instance type or AMI."
    )
    assert failure["ErrorMessage"] == expected, (
        f"error message for the {_ARM_TYPE} override: expected {expected!r}, "
        f"got {failure['ErrorMessage']!r}"
    )
    assert failure["Lifecycle"] == "on-demand", f"error lifecycle {failure.get('Lifecycle')!r}"

    described = _poll(
        lambda: _fleet_instance_ids(ec2, fleet_id),
        lambda found: instance_id in found,
        "the launched instance carrying the fleet's id tag",
        min(300.0, max(30.0, left - 700.0)),
    )
    assert described == {instance_id: _GOOD_TYPE}, (
        f"instances tagged with the fleet's id: expected only the {_GOOD_TYPE} it reported, "
        f"got {described!r}"
    )
    reservation = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]
    real = reservation["Instances"][0]
    assert real["ImageId"] == ami and real["SubnetId"] == subnet, (
        f"launched instance image/subnet {real['ImageId']!r}/{real['SubnetId']!r} do not match "
        f"the template image and the override subnet"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
