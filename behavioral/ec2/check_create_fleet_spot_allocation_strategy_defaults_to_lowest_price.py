"""create-fleet-spot-allocation-strategy-defaults-to-lowest-price."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-fleet-spot-allocation-strategy-defaults-to-lowest-price"
GROUP = "ec2-fleet"
SERVICES = ["ec2"]

_INSTANCE_TYPE = "t3.micro"
_GONE = {"deleted", "deleted_running", "deleted_terminating"}


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the given not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _amazon_linux_image(ec2) -> str:
    """The newest available Amazon-owned AL2023 minimal x86_64 image in this Region."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-minimal-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "no Amazon-owned AL2023 minimal x86_64 image is listed in this Region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _fleet(ec2, fleet_id: str) -> dict:
    found = ec2.describe_fleets(FleetIds=[fleet_id])["Fleets"]
    assert len(found) == 1, f"describing one fleet id returned {len(found)} fleets"
    return found[0]


def _await_fleet(ec2, ctx, fleet_id: str, done, what: str) -> dict:
    """Read the fleet until ``done(fleet)``; raise naming ``what`` on timeout."""
    left = ctx.time_left()
    budget = 180.0 if left is None else max(5.0, min(180.0, left - 90.0))
    deadline = time.monotonic() + budget
    while True:
        fleet = _fleet(ec2, fleet_id)
        if done(fleet):
            return fleet
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{what}: not reached within {budget:.0f}s, fleet state {fleet.get('FleetState')!r}"
            )
        time.sleep(2)


def _delete_fleet(ec2, ctx, fleet_id: str) -> None:
    """Delete the fleet with its instances and wait until it reads as deleted."""
    out = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=True)
    refused = out.get("UnsuccessfulFleetDeletions") or []
    if refused:
        state = _fleet(ec2, fleet_id).get("FleetState")
        if state not in _GONE:
            raise AssertionError(f"fleet delete refused: {refused!r}, fleet state {state!r}")
    _await_fleet(ec2, ctx, fleet_id, lambda f: f.get("FleetState") in _GONE, "fleet deleted")


def _create_fleet(ec2, template_id: str, name: str, spot_options: dict | None) -> str:
    extra = {} if spot_options is None else {"SpotOptions": spot_options}
    out = ec2.create_fleet(
        Type="maintain",
        LaunchTemplateConfigs=[{
            "LaunchTemplateSpecification": {"LaunchTemplateId": template_id, "Version": "$Latest"},
        }],
        # Zero capacity: the fleet records its options and launches nothing.
        TargetCapacitySpecification={
            "TotalTargetCapacity": 0,
            "SpotTargetCapacity": 0,
            "OnDemandTargetCapacity": 0,
            "DefaultTargetCapacityType": "spot",
        },
        TagSpecifications=[{
            "ResourceType": "fleet",
            "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}],
        }],
        **extra,
    )
    fleet_id = out.get("FleetId")
    assert fleet_id, f"CreateFleet returned no FleetId: errors={out.get('Errors')!r}"
    return fleet_id


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An EC2 Fleet created without SpotOptions.AllocationStrategy reads back as lowestPrice,
    while a fleet that names a strategy keeps the one it named.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_SpotOptionsRequest.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-fleetalloc-")
    image_id = _amazon_linux_image(ec2)

    template_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": image_id, "InstanceType": _INSTANCE_TYPE},
        TagSpecifications=[{
            "ResourceType": "launch-template",
            "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}],
        }],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
        "InvalidLaunchTemplateId.NotFound",
    ))

    default_id = _create_fleet(ec2, template_id, f"{name}-default", None)
    ctx.on_cleanup(lambda: _delete_fleet(ec2, ctx, default_id))
    named_id = _create_fleet(ec2, template_id, f"{name}-named", {"AllocationStrategy": "diversified"})
    ctx.on_cleanup(lambda: _delete_fleet(ec2, ctx, named_id))
    assert default_id != named_id, "two CreateFleet calls returned the same fleet id"

    default = _await_fleet(ec2, ctx, default_id, lambda f: f.get("FleetState") == "active",
                           "default fleet active")
    named = _await_fleet(ec2, ctx, named_id, lambda f: f.get("FleetState") == "active",
                         "named fleet active")

    # DescribeFleets spells the default in its camel-case form, outside the request enum.
    default_strategy = (default.get("SpotOptions") or {}).get("AllocationStrategy")
    assert default_strategy == "lowestPrice", (
        f"a fleet created without an allocation strategy reads {default_strategy!r}, "
        f"expected 'lowestPrice'"
    )
    named_strategy = (named.get("SpotOptions") or {}).get("AllocationStrategy")
    assert named_strategy == "diversified", (
        f"a fleet created with 'diversified' reads {named_strategy!r}"
    )

    capacity = default["TargetCapacitySpecification"]
    assert (capacity["TotalTargetCapacity"], capacity["DefaultTargetCapacityType"]) == (0, "spot"), (
        f"the default fleet's capacity reads {capacity!r}, expected 0 of type spot"
    )
    assert default["Type"] == "maintain", f"the default fleet's type reads {default['Type']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
