"""create-fleet-overrides-unknown-subnet-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-fleet-overrides-unknown-subnet-rejected"
GROUP = "error-semantics"
SERVICES = ["ec2"]

_SIZE = "t3.micro"
_GHOST_SUBNET = "subnet-00000000000000000"
_EXPECTED_REFUSAL = (
    "InvalidSubnetID.NotFound",
    f"The subnet ID '{_GHOST_SUBNET}' does not exist",
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An instant CreateFleet whose override names a never-allocated subnet fails with
    InvalidSubnetID.NotFound and its exact message and leaves no fleet behind; the same
    template overridden with a real subnet launches one instance of the requested type there."""
    ec2 = ctx.client("ec2")
    template_id = _make_template(ctx, ec2)

    def fleet_request(subnet_id, label):
        return {
            "Type": "instant",
            "LaunchTemplateConfigs": [{
                "LaunchTemplateSpecification": {
                    "LaunchTemplateId": template_id, "Version": "$Latest",
                },
                "Overrides": [{"SubnetId": subnet_id}],
            }],
            "TargetCapacitySpecification": {
                "DefaultTargetCapacityType": "on-demand", "TotalTargetCapacity": 1,
            },
            "TagSpecifications": [{"ResourceType": "fleet", "Tags": _owned_tags(label)}],
        }

    # The refused request carries a label only this run uses, so the follow-up search for a
    # fleet it might have left behind reads nothing but this check's own resources.
    bad_label = ctx.unique_name("sim2real-behav-fleet-")
    try:
        surprise = ec2.create_fleet(**fleet_request(_GHOST_SUBNET, bad_label))
    except ClientError as exc:
        err = exc.response["Error"]
        observed = (err.get("Code"), err.get("Message"))
        assert observed == _EXPECTED_REFUSAL, (
            f"CreateFleet on a missing subnet: expected {_EXPECTED_REFUSAL!r}, got {observed!r}"
        )
    else:
        ctx.on_cleanup(_fleet_teardown(ctx, ec2, surprise))
        raise AssertionError(
            f"CreateFleet on a missing subnet should fail with {_EXPECTED_REFUSAL[0]}, "
            f"but it returned {surprise!r}"
        )
    leftovers = _fleet_ids_labelled(ec2, bad_label)
    assert not leftovers, (
        f"no fleet should exist after the refused CreateFleet; found {sorted(leftovers)!r} "
        f"labelled {bad_label!r}"
    )

    # Control: only the subnet changes, and the launch goes through.
    real_subnet = _real_subnet(ctx, ec2)
    good = ec2.create_fleet(**fleet_request(real_subnet, ctx.unique_name("sim2real-behav-fleet-")))
    ctx.on_cleanup(_fleet_teardown(ctx, ec2, good))
    ids = [iid for batch in good.get("Instances", []) for iid in batch["InstanceIds"]]
    assert len(ids) == 1, (
        f"the control fleet should launch 1 instance, got Instances={good.get('Instances')!r}"
    )
    seen = _wait_for(
        ctx, lambda: _instance_or_none(ec2, ids[0]), lambda inst: inst is not None,
        cap_s=120.0, pause_s=3.0, label=f"DescribeInstances returning {ids[0]}",
    )
    assert (seen["InstanceType"], seen["SubnetId"]) == (_SIZE, real_subnet), (
        f"control instance: expected type/subnet {(_SIZE, real_subnet)!r}, "
        f"got {(seen['InstanceType'], seen['SubnetId'])!r}"
    )


def _owned_tags(label):
    return [{"Key": "sim2real", "Value": "1"}, {"Key": "Name", "Value": label}]


def _make_template(ctx, ec2):
    """A launch template on the region's newest Amazon Linux 2023 x86_64 image."""
    found = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert found, "DescribeImages returned no available Amazon Linux 2023 x86_64 image"
    image_id = max(found, key=lambda img: img["CreationDate"])["ImageId"]
    name = ctx.unique_name("sim2real-behav-lt-")
    template_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": image_id, "InstanceType": _SIZE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _owned_tags(name)}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id))
    return template_id


def _real_subnet(ctx, ec2):
    """First subnet of the run's network whose zone sells the instance size."""
    net = ctx.network()
    zones = {
        row["Location"]
        for row in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_SIZE]}],
        )["InstanceTypeOfferings"]
    }
    for zone in net.availability_zones:
        if zone in zones:
            return net.subnets[zone]
    raise AssertionError(
        f"{_SIZE} is sold in none of the network's zones {net.availability_zones!r}"
    )


def _fleet_ids_labelled(ec2, label):
    """Every fleet carrying Name=label, across all DescribeFleets pages."""
    matched = set()
    kwargs = {}
    while True:
        page = ec2.describe_fleets(**kwargs)
        for fleet in page["Fleets"]:
            if {"Key": "Name", "Value": label} in fleet.get("Tags", []):
                matched.add(fleet["FleetId"])
        if not page.get("NextToken"):
            return matched
        kwargs = {"NextToken": page["NextToken"]}


def _fleet_teardown(ctx, ec2, created):
    """Cleanup for one instant fleet: delete it with its instances, then see each one terminate."""
    fleet_id = created["FleetId"]
    launched = [iid for batch in created.get("Instances", []) for iid in batch["InstanceIds"]]

    def teardown():
        out = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=True)
        errors = [
            row for row in out.get("UnsuccessfulFleetDeletions", [])
            if row["Error"]["Code"] != "fleetIdDoesNotExist"
        ]
        if errors:
            raise RuntimeError(f"DeleteFleets {fleet_id} reported {errors!r}")
        for iid in launched:
            try:
                ec2.terminate_instances(InstanceIds=[iid])
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
                    continue
                raise
            _wait_for(
                ctx, lambda iid=iid: _instance_or_none(ec2, iid),
                lambda inst: inst is None or inst["State"]["Name"] == "terminated",
                cap_s=600.0, pause_s=5.0, label=f"instance {iid} terminated",
            )

    return teardown


def _instance_or_none(ec2, instance_id):
    try:
        reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    for reservation in reservations:
        for inst in reservation.get("Instances", []):
            return inst
    return None


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own cap, ended a wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _wait_for(ctx, read, done, *, cap_s, pause_s, label):
    """Re-read until done(value) holds and return that value; raise when the wait runs out."""
    limit = _budget_s(ctx, cap_s)
    stop_at = time.monotonic() + limit
    value = read()
    while not done(value):
        if time.monotonic() >= stop_at:
            if _budget_spent(ctx):
                raise TimeoutError(f"{label}: the run budget ended first; not graded")
            raise AssertionError(f"{label}: still not true after {limit:.0f}s (latest: {value!r})")
        time.sleep(pause_s)
        value = read()
    return value


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
