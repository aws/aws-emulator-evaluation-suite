"""update-group-reservation-target-beside-default-preference-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-group-reservation-target-beside-default-preference-rejected"
GROUP = "capacity-reservations"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
# Syntactically valid reservation id that names nothing in the account.
_MADE_UP_RESERVATION = "cr-09f8e7d6c5b4a3921"


def _refusal_of(fn) -> tuple[str, str]:
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"UpdateAutoScalingGroup accepted a request it should refuse: {out!r}")


def _new_template(ctx, ec2) -> str:
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    name = ctx.unique_name("sim2real-crd-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": ami, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )

    def gone() -> None:
        try:
            ec2.delete_launch_template(LaunchTemplateName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidLaunchTemplateName.NotFoundException":
                raise

    ctx.on_cleanup(gone)
    return name


def _spec(asg, name: str):
    found = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(found) == 1, f"DescribeAutoScalingGroups returned {len(found)} groups for the name"
    return found[0].get("CapacityReservationSpecification")


def _discard(asg, name: str) -> None:
    if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    deadline = time.monotonic() + 240
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} still listed 240 s after ForceDelete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAutoScalingGroup refuses a CapacityReservationTarget beside preference default and keeps
    the group's capacity-reservations-only preference; the update without the target applies.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/capacity-reservation-create-asg-procedure.html
    """
    asg = ctx.client("autoscaling")
    template = _new_template(ctx, ctx.client("ec2"))
    name = ctx.unique_name("sim2real-crd-")
    ctx.on_cleanup(lambda: _discard(asg, name))
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=1, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        VPCZoneIdentifier=ctx.network().subnet_ids[0],
        CapacityReservationSpecification={"CapacityReservationPreference": "capacity-reservations-only"},
        Tags=[{"ResourceId": name, "ResourceType": "auto-scaling-group", "Key": "sim2real",
               "Value": CHECK, "PropagateAtLaunch": False}],
    )
    first = _spec(asg, name)
    assert first == {"CapacityReservationPreference": "capacity-reservations-only"}, (
        f"the group created with capacity-reservations-only reads {first!r}"
    )

    got = _refusal_of(lambda: asg.update_auto_scaling_group(
        AutoScalingGroupName=name,
        CapacityReservationSpecification={
            "CapacityReservationPreference": "default",
            "CapacityReservationTarget": {"CapacityReservationIds": [_MADE_UP_RESERVATION]},
        },
    ))
    expected = ("ValidationError",
                "You can't specify CapacityReservationPreference as default or none and provide a "
                "CapacityReservationTarget in the same request.")
    assert got == expected, f"default plus a target answered {got!r}, expected {expected!r}"
    kept = _spec(asg, name)
    assert kept == first, f"the refused update changed the specification from {first!r} to {kept!r}"

    asg.update_auto_scaling_group(
        AutoScalingGroupName=name,
        CapacityReservationSpecification={"CapacityReservationPreference": "default"},
    )
    deadline = time.monotonic() + 60
    now = _spec(asg, name)
    while now != {"CapacityReservationPreference": "default"} and time.monotonic() < deadline:
        time.sleep(1)
        now = _spec(asg, name)
    assert now == {"CapacityReservationPreference": "default"}, (
        f"after updating to preference default without a target the group reads {now!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
