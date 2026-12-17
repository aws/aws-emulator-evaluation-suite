"""create-fleet-members-read-back-from-describe-fleets."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-fleet-members-read-back-from-describe-fleets"
GROUP = "fleet"
SERVICES = ["ec2"]


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_fleet(ec2, fleet_id):
    """Delete the fleet, raise on a refused entry, and wait until it reads as deleted."""
    answer = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=True)
    refused = [
        e for e in answer.get("UnsuccessfulFleetDeletions", [])
        if e.get("Error", {}).get("Code") != "fleetIdDoesNotExist"
    ]
    if refused:
        raise AssertionError(f"DeleteFleets refused the fleet: {refused!r}")
    deadline = time.monotonic() + 120
    while True:
        fleets = ec2.describe_fleets(FleetIds=[fleet_id])["Fleets"]
        if not fleets or fleets[0]["FleetState"].startswith("deleted"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"fleet still {fleets[0]['FleetState']!r} after its delete")
        time.sleep(2)


def _amazon_linux_image(ec2):
    """The newest available Amazon-owned Amazon Linux 2023 x86_64 image id."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "no Amazon-owned Amazon Linux 2023 x86_64 image is available"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A maintain fleet created with zero capacity and a future validity window reads back from
    DescribeFleets with every member the create set, override by override and option by option.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-fleet-members-")
    image = _amazon_linux_image(ec2)

    template_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": name}]}
        ],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
            "InvalidLaunchTemplateId.NotFound",
        )
    )
    assert re.fullmatch(r"lt-[0-9a-f]+", template_id), f"LaunchTemplateId has the form {template_id[:3]!r}..."

    # A validity window that opens days from now keeps the fleet from launching anything.
    start = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    valid_from = start + datetime.timedelta(days=2)
    valid_until = start + datetime.timedelta(days=4)
    configs = [
        {
            "LaunchTemplateSpecification": {"LaunchTemplateId": template_id, "Version": "1"},
            "Overrides": [
                {"InstanceType": "t3.micro", "Priority": 1.0, "WeightedCapacity": 2.0},
                {"InstanceType": "t3a.micro", "Priority": 4.0, "WeightedCapacity": 5.0},
            ],
        }
    ]
    capacity = {
        "TotalTargetCapacity": 0,
        "OnDemandTargetCapacity": 0,
        "SpotTargetCapacity": 0,
        "DefaultTargetCapacityType": "spot",
    }
    spot = {"AllocationStrategy": "capacity-optimized", "InstanceInterruptionBehavior": "terminate"}
    on_demand = {"AllocationStrategy": "prioritized"}

    fleet_id = ec2.create_fleet(
        Type="maintain",
        ExcessCapacityTerminationPolicy="no-termination",
        ReplaceUnhealthyInstances=True,
        TerminateInstancesWithExpiration=True,
        ValidFrom=valid_from,
        ValidUntil=valid_until,
        SpotOptions=spot,
        OnDemandOptions=on_demand,
        LaunchTemplateConfigs=configs,
        TargetCapacitySpecification=capacity,
        TagSpecifications=[{"ResourceType": "fleet", "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["FleetId"]
    ctx.on_cleanup(lambda: _remove_fleet(ec2, fleet_id))
    assert re.fullmatch(r"fleet-[0-9a-f-]+", fleet_id), f"FleetId has the form {fleet_id[:6]!r}..."

    deadline = time.monotonic() + 60
    while True:
        fleets = ec2.describe_fleets(FleetIds=[fleet_id])["Fleets"]
        if fleets:
            break
        if time.monotonic() > deadline:
            raise AssertionError("DescribeFleets never listed the created fleet")
        time.sleep(2)
    assert len(fleets) == 1, f"DescribeFleets by id returned {len(fleets)} fleets"
    fleet = fleets[0]

    assert fleet["FleetId"] == fleet_id, "DescribeFleets by id answered a different FleetId"
    assert fleet["Type"] == "maintain", f"Type read back as {fleet.get('Type')!r}"
    assert fleet.get("ExcessCapacityTerminationPolicy") == "no-termination", (
        f"ExcessCapacityTerminationPolicy read back as {fleet.get('ExcessCapacityTerminationPolicy')!r}"
    )
    assert fleet.get("ReplaceUnhealthyInstances") is True, (
        f"ReplaceUnhealthyInstances read back as {fleet.get('ReplaceUnhealthyInstances')!r}"
    )
    assert fleet.get("TerminateInstancesWithExpiration") is True, (
        f"TerminateInstancesWithExpiration read back as {fleet.get('TerminateInstancesWithExpiration')!r}"
    )
    assert fleet.get("ValidFrom") == valid_from, (
        f"ValidFrom read back as {fleet.get('ValidFrom')!r}, sent {valid_from!r}"
    )
    assert fleet.get("ValidUntil") == valid_until, (
        f"ValidUntil read back as {fleet.get('ValidUntil')!r}, sent {valid_until!r}"
    )
    assert fleet.get("SpotOptions") == spot, f"SpotOptions read back as {fleet.get('SpotOptions')!r}"
    assert fleet.get("OnDemandOptions") == on_demand, (
        f"OnDemandOptions read back as {fleet.get('OnDemandOptions')!r}"
    )
    assert fleet.get("TargetCapacitySpecification") == capacity, (
        f"TargetCapacitySpecification read back as {fleet.get('TargetCapacitySpecification')!r}"
    )
    assert fleet.get("LaunchTemplateConfigs") == configs, (
        f"LaunchTemplateConfigs read back as {fleet.get('LaunchTemplateConfigs')!r}"
    )
    assert {"Key": "sim2real", "Value": name} in fleet.get("Tags", []), (
        f"the fleet's tags read back as {fleet.get('Tags')!r}"
    )
    assert fleet.get("FulfilledCapacity") == 0.0, (
        f"a zero-capacity fleet reports FulfilledCapacity {fleet.get('FulfilledCapacity')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
