"""create-group-reservation-target-beside-none-preference-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-group-reservation-target-beside-none-preference-rejected"
GROUP = "capacity-reservations"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
# A well-formed reservation id this account never created; the refusal precedes any lookup of it.
_UNOWNED_RESERVATION = "cr-0a1b2c3d4e5f60718"


def _rejection(fn) -> tuple[str, str]:
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, but a refusal was expected: {resp!r}")


def _template(ctx, ec2) -> str:
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    name = ctx.unique_name("sim2real-crn-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": ami, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )

    def remove() -> None:
        try:
            ec2.delete_launch_template(LaunchTemplateName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidLaunchTemplateName.NotFoundException":
                raise

    ctx.on_cleanup(remove)
    return name


def _groups(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _delete_group(asg, name: str) -> None:
    if not _groups(asg, name):
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    deadline = time.monotonic() + 240
    while _groups(asg, name):
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} still listed 240 s after ForceDelete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAutoScalingGroup refuses a CapacityReservationTarget beside preference none and creates
    no group; the same request without the target creates the group with preference none.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/target-capacity-reservations.html
    """
    asg = ctx.client("autoscaling")
    template = _template(ctx, ctx.client("ec2"))
    name = ctx.unique_name("sim2real-crn-")
    ctx.on_cleanup(lambda: _delete_group(asg, name))

    def create(spec: dict) -> dict:
        return asg.create_auto_scaling_group(
            AutoScalingGroupName=name, MinSize=0, MaxSize=1, DesiredCapacity=0,
            LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
            VPCZoneIdentifier=ctx.network().subnet_ids[0],
            CapacityReservationSpecification=spec,
            Tags=[{"ResourceId": name, "ResourceType": "auto-scaling-group", "Key": "sim2real",
                   "Value": CHECK, "PropagateAtLaunch": False}],
        )

    got = _rejection(lambda: create({
        "CapacityReservationPreference": "none",
        "CapacityReservationTarget": {"CapacityReservationIds": [_UNOWNED_RESERVATION]},
    }))
    expected = ("ValidationError",
                "You can't specify CapacityReservationPreference as default or none and provide a "
                "CapacityReservationTarget in the same request.")
    assert got == expected, f"none plus a target answered {got!r}, expected {expected!r}"
    assert _groups(asg, name) == [], "the refused create still left a group under its name"

    create({"CapacityReservationPreference": "none"})
    listed = _groups(asg, name)
    assert len(listed) == 1, f"the create without a target listed {len(listed)} groups"
    spec = listed[0].get("CapacityReservationSpecification")
    assert spec == {"CapacityReservationPreference": "none"}, (
        f"the group created with preference none reads CapacityReservationSpecification {spec!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
