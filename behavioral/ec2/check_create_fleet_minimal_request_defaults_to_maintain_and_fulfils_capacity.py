"""create-fleet-minimal-request-defaults-to-maintain-and-fulfils-capacity."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-fleet-minimal-request-defaults-to-maintain-and-fulfils-capacity"
GROUP = "fleet"
SERVICES = ["ec2"]

_TYPE = "t3.micro"


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 120.0))


def _zone_subnet(ec2, network) -> str:
    """The run network's subnet in the first available zone that offers the fleet's type."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    live = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    picks = [z for z in network.availability_zones if z in offered and z in live]
    assert picks, f"no zone among {network.availability_zones!r} offers {_TYPE}"
    return network.subnets[picks[0]]


def _amazon_linux_image(ec2) -> str:
    """The newest available Amazon-owned Amazon Linux 2023 x86_64 image."""
    found = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert found, "no Amazon-owned Amazon Linux 2023 x86_64 image is available"
    return max(found, key=lambda img: img["CreationDate"])["ImageId"]


def _tagged_instances(ec2, marker: str) -> list[dict]:
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:sim2real", "Values": [marker]}]
    )
    return [i for p in pages for r in p["Reservations"] for i in r["Instances"]]


def _terminate_marked(ctx, ec2, marker: str) -> None:
    """Terminate every instance carrying this run's marker and wait until each is terminated."""
    deadline = time.monotonic() + _cap(ctx, 300.0)
    asked: set[str] = set()
    while True:
        open_ids = [
            i["InstanceId"] for i in _tagged_instances(ec2, marker)
            if i["State"]["Name"] != "terminated"
        ]
        if not open_ids:
            return
        fresh = sorted(set(open_ids) - asked)
        if fresh:
            ec2.terminate_instances(InstanceIds=fresh)
            asked.update(fresh)
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(open_ids)} fleet instance(s) not terminated in time")
        time.sleep(2)


def _delete_fleet(ec2, fleet_id: str) -> None:
    out = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=True)
    failed = [
        u for u in out.get("UnsuccessfulFleetDeletions", [])
        if u["Error"]["Code"] != "fleetIdDoesNotExist"
    ]
    if failed:
        raise AssertionError(f"DeleteFleets left the fleet: {failed!r}")


def _delete_template(ec2, template_id: str) -> None:
    try:
        ec2.delete_launch_template(LaunchTemplateId=template_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
            raise


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CreateFleet naming only a launch template, a total target capacity and a default capacity
    type is a maintain fleet with the documented defaults, and it launches that capacity.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateFleet.html
    """
    ec2 = ctx.client("ec2")
    subnet = _zone_subnet(ec2, ctx.network())
    marker = ctx.unique_name("sim2real-fleet-min-")
    marks = [{"Key": "sim2real", "Value": marker}]

    template = ec2.create_launch_template(
        LaunchTemplateName=marker,
        LaunchTemplateData={
            "ImageId": _amazon_linux_image(ec2),
            "InstanceType": _TYPE,
            "NetworkInterfaces": [{"DeviceIndex": 0, "SubnetId": subnet}],
            "TagSpecifications": [
                {"ResourceType": "instance", "Tags": marks},
                {"ResourceType": "volume", "Tags": marks},
            ],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": marks}],
    )["LaunchTemplate"]
    template_id = template["LaunchTemplateId"]
    ctx.on_cleanup(lambda tid=template_id: _delete_template(ec2, tid))
    ctx.on_cleanup(lambda m=marker: _terminate_marked(ctx, ec2, m))

    created = ec2.create_fleet(
        LaunchTemplateConfigs=[{
            "LaunchTemplateSpecification": {"LaunchTemplateId": template_id, "Version": "$Latest"},
        }],
        TargetCapacitySpecification={"TotalTargetCapacity": 1, "DefaultTargetCapacityType": "on-demand"},
        TagSpecifications=[{"ResourceType": "fleet", "Tags": marks}],
    )
    fleet_id = created["FleetId"]
    ctx.on_cleanup(lambda fid=fleet_id: _delete_fleet(ec2, fid))
    assert re.fullmatch(r"fleet-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", fleet_id), (
        f"fleet id has shape {fleet_id!r}"
    )
    assert created.get("Instances", []) == [], (
        f"a fleet that defaults to maintain listed instances in its create answer: {created['Instances']!r}"
    )

    fleet = ec2.describe_fleets(FleetIds=[fleet_id])["Fleets"]
    assert [f["FleetId"] for f in fleet] == [fleet_id], f"DescribeFleets returned {fleet!r}"
    fleet = fleet[0]
    settings = {
        "Type": fleet.get("Type"),
        "ExcessCapacityTerminationPolicy": fleet.get("ExcessCapacityTerminationPolicy"),
        "ReplaceUnhealthyInstances": fleet.get("ReplaceUnhealthyInstances"),
        "TerminateInstancesWithExpiration": fleet.get("TerminateInstancesWithExpiration"),
        "OnDemandAllocationStrategy": fleet.get("OnDemandOptions", {}).get("AllocationStrategy"),
        "TotalTargetCapacity": fleet["TargetCapacitySpecification"]["TotalTargetCapacity"],
        "DefaultTargetCapacityType": fleet["TargetCapacitySpecification"]["DefaultTargetCapacityType"],
    }
    expected = {
        "Type": "maintain",
        "ExcessCapacityTerminationPolicy": "termination",
        "ReplaceUnhealthyInstances": False,
        "TerminateInstancesWithExpiration": False,
        "OnDemandAllocationStrategy": "lowestPrice",
        "TotalTargetCapacity": 1,
        "DefaultTargetCapacityType": "on-demand",
    }
    assert settings == expected, f"the fleet's settings read {settings!r}, expected {expected!r}"

    deadline = time.monotonic() + _cap(ctx, 600.0)
    while True:
        active = ec2.describe_fleet_instances(FleetId=fleet_id)["ActiveInstances"]
        state = ec2.describe_fleets(FleetIds=[fleet_id])["Fleets"][0]
        if len(active) == 1 and state.get("FulfilledCapacity") == 1.0:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"fleet held {len(active)} active instance(s), fulfilled "
                f"{state.get('FulfilledCapacity')!r}, activity {state.get('ActivityStatus')!r}"
            )
        time.sleep(2)

    launched_id = active[0]["InstanceId"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", launched_id), f"fleet instance id has shape {launched_id!r}"
    assert active[0]["InstanceType"] == _TYPE, f"the fleet launched a {active[0]['InstanceType']!r}"
    mine = {i["InstanceId"]: i for i in _tagged_instances(ec2, marker)}
    assert set(mine) == {launched_id}, (
        f"instances carrying the template's tag are {sorted(mine)!r}, expected only the fleet's one"
    )
    assert mine[launched_id]["SubnetId"] == subnet, "the fleet's instance is not in the template's subnet"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
