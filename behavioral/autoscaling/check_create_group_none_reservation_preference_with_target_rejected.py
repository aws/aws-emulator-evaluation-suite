"""create-group-none-reservation-preference-with-target-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-group-none-reservation-preference-with-target-rejected"
GROUP = "capacity-reservations"
SERVICES = ["autoscaling"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
# A well-formed reservation id; the refusal under test does not depend on it existing.
_RESERVATION = "cr-0123456789abcdef0"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _own_subnet(ctx, ec2) -> str:
    """A subnet in a tagged VPC of the check's own, both deletes registered as made."""
    vpc = ec2.create_vpc(
        CidrBlock="10.73.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [_TAG]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zone = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}]
    )["AvailabilityZones"][0]["ZoneName"]
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.73.8.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [_TAG]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    return subnet


def _drop_group(asg, name: str) -> None:
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError" and "not found" in str(exc):
            return
        raise
    deadline = time.monotonic() + 240
    while True:
        if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} still described 240 s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAutoScalingGroup refuses a capacity reservation preference of none that also names a
    reservation target and creates no group; the same request without the target creates it.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/target-capacity-reservations.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    subnet = _own_subnet(ctx, ec2)
    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    lt_name = ctx.unique_name("sim2real-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_TAG]}],
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=lt_name),
                             "InvalidLaunchTemplateName.NotFoundException"))

    group = ctx.unique_name("sim2real-asg-")
    request = {
        "AutoScalingGroupName": group, "MinSize": 0, "MaxSize": 0, "DesiredCapacity": 0,
        "LaunchTemplate": {"LaunchTemplateName": lt_name, "Version": "$Latest"},
        "VPCZoneIdentifier": subnet,
        "Tags": [{**_TAG, "PropagateAtLaunch": True}],
    }
    # Registered before the refused call, so a target that wrongly accepts it is still cleaned up.
    ctx.on_cleanup(lambda: _drop_group(asg, group))

    got = _refusal(lambda: asg.create_auto_scaling_group(
        **request,
        CapacityReservationSpecification={
            "CapacityReservationPreference": "none",
            "CapacityReservationTarget": {"CapacityReservationIds": [_RESERVATION]},
        },
    ))
    expected = (
        "ValidationError",
        "You can't specify CapacityReservationPreference as default or none and provide a "
        "CapacityReservationTarget in the same request.",
    )
    assert got == expected, f"preference none with a target gave {got!r}, expected {expected!r}"
    absent = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
    assert absent == [], f"the refused create still left {len(absent)} group(s) under its name"

    asg.create_auto_scaling_group(
        **request,
        CapacityReservationSpecification={"CapacityReservationPreference": "none"},
    )
    deadline = time.monotonic() + 60
    while True:
        groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
        if groups or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert len(groups) == 1, f"the accepted create describes as {len(groups)} groups"
    spec = groups[0].get("CapacityReservationSpecification")
    assert spec == {"CapacityReservationPreference": "none"}, (
        f"the created group's reservation specification reads {spec!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
