"""capacity-reservation-target-with-two-reservation-ids-rejected-while-one-id-is-launched-into."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "capacity-reservation-target-with-two-reservation-ids-rejected-while-one-id-is-launched-into"
GROUP = "capacity-reservations"
SERVICES = ["autoscaling", "ec2"]

_LAUNCH_WAIT_S = 600
_TYPE = "t3.micro"
_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120.0))


def _usable_zone(ec2, itype: str) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {itype!r}; offered in {sorted(offered)!r}"
    return zones[0]


def _delete_subnet(ec2, subnet: str) -> None:
    """Delete the subnet, waiting out network interfaces a terminated instance still releases."""
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))


def _remove_group(asg, name: str, budget_s: float = 600.0) -> None:
    """Force-delete the group and wait until it is no longer described."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if not (err["Code"] == "ValidationError" and "not found" in err["Message"]):
            raise
    deadline = time.monotonic() + budget_s
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"Auto Scaling group {name!r} still described after {budget_s}s")
        time.sleep(2)


def _reservation(ctx, ec2, zone: str, mark: list) -> str:
    """A targeted one-instance reservation, cancelled at cleanup, polled until active."""
    cr = ec2.create_capacity_reservation(
        InstanceType=_TYPE, InstancePlatform="Linux/UNIX", AvailabilityZone=zone, InstanceCount=1,
        InstanceMatchCriteria="targeted", EndDateType="unlimited",
        TagSpecifications=[{"ResourceType": "capacity-reservation", "Tags": mark}],
    )["CapacityReservation"]
    cr_id = cr["CapacityReservationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.cancel_capacity_reservation(CapacityReservationId=cr_id),
                             "InvalidCapacityReservationId.NotFound"))
    assert re.fullmatch(r"cr-[0-9a-f]{17}", cr_id), f"reservation id has shape {len(cr_id)} chars"
    _available(ctx, ec2, cr_id, lambda r: r["State"] == "active", "the reservation never became active")
    return cr_id


def _available(ctx, ec2, cr_id: str, done, what: str, budget_s: float = 300.0) -> dict:
    deadline = time.monotonic() + _cap(ctx, budget_s)
    while True:
        r = ec2.describe_capacity_reservations(CapacityReservationIds=[cr_id])["CapacityReservations"][0]
        if done(r):
            return r
        assert time.monotonic() < deadline, (
            f"{what} within {budget_s}s: state {r['State']!r}, available {r['AvailableInstanceCount']!r}"
        )
        time.sleep(2)


def _members(asg, group: str) -> dict:
    found = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
    assert len(found) == 1, f"DescribeAutoScalingGroups returned {len(found)} groups for the name"
    return {i["InstanceId"]: i["LifecycleState"] for i in found[0]["Instances"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """A capacity-reservations-only group whose CapacityReservationTarget lists two reservation ids
    is refused and not created; with one id it launches its instance into that reservation.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/target-capacity-reservations.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    asg = ctx.client("autoscaling")

    group = ctx.unique_name("sim2real-xsvc-crt-asg-")
    refused = ctx.unique_name("sim2real-xsvc-crt-two-")
    template = ctx.unique_name("sim2real-xsvc-crt-lt-")
    mark = [{"Key": "sim2real", "Value": CHECK}]

    zone = _usable_zone(ec2, _TYPE)
    vpc = ec2.create_vpc(
        CidrBlock="10.86.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": mark}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.86.4.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": mark}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ec2, subnet))

    image = ssm.get_parameter(Name=_AMI)["Parameter"]["Value"]
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={
            "ImageId": image, "InstanceType": _TYPE,
            "TagSpecifications": [{"ResourceType": "instance", "Tags": mark},
                                  {"ResourceType": "volume", "Tags": mark}],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": mark}],
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=template),
                             "InvalidLaunchTemplateName.NotFoundException"))

    first = _reservation(ctx, ec2, zone, mark)
    second = _reservation(ctx, ec2, zone, mark)

    def create(name: str, ids: list) -> dict:
        return asg.create_auto_scaling_group(
            AutoScalingGroupName=name,
            LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
            MinSize=0, MaxSize=1, DesiredCapacity=1, VPCZoneIdentifier=subnet,
            CapacityReservationSpecification={
                "CapacityReservationPreference": "capacity-reservations-only",
                "CapacityReservationTarget": {"CapacityReservationIds": ids},
            },
            Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
        )

    ctx.on_cleanup(lambda: _remove_group(asg, refused))
    got = _error(lambda: create(refused, [first, second]))
    assert got == ("ValidationError", (
        "Specifying more than one target CapacityReservationIds or "
        "CapacityReservationResoureGroupArns is not supported."
    )), f"a target of two reservation ids answered {got!r}"
    absent = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[refused])["AutoScalingGroups"]
    assert absent == [], f"the refused group exists anyway: {len(absent)} described"

    create(group, [first])
    ctx.on_cleanup(lambda: _remove_group(asg, group))
    spec = asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[group])["AutoScalingGroups"][0].get("CapacityReservationSpecification")
    assert spec == {"CapacityReservationPreference": "capacity-reservations-only",
                    "CapacityReservationTarget": {"CapacityReservationIds": [first]}}, (
        f"the group's capacity reservation specification reads back as {spec!r}"
    )

    deadline = time.monotonic() + _cap(ctx, _LAUNCH_WAIT_S)
    states = _members(asg, group)
    while not (len(states) == 1 and set(states.values()) == {"InService"}):
        assert time.monotonic() < deadline, f"no instance reached InService; states {states!r}"
        time.sleep(2)
        states = _members(asg, group)
    instance = next(iter(states))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance), f"instance id has shape {len(instance)} chars"

    described = ec2.describe_instances(InstanceIds=[instance])["Reservations"][0]["Instances"][0]
    target = described.get("CapacityReservationId")
    assert target == first, "the instance did not launch into the targeted reservation"
    pref = described.get("CapacityReservationSpecification", {}).get("CapacityReservationTarget", {})
    assert pref.get("CapacityReservationId") == first, (
        f"the instance's reservation target is {sorted(pref)!r}, not the group's reservation"
    )
    used = _available(ctx, ec2, first, lambda r: r["AvailableInstanceCount"] == 0,
                      "the targeted reservation never showed its slot used")
    assert used["TotalInstanceCount"] == 1, f"total count is {used['TotalInstanceCount']!r}"
    spare = ec2.describe_capacity_reservations(CapacityReservationIds=[second])["CapacityReservations"][0]
    assert spare["AvailableInstanceCount"] == 1, (
        f"the reservation the group does not target has {spare['AvailableInstanceCount']!r} available"
    )

    _remove_group(asg, group, budget_s=_cap(ctx, 600.0))
    _available(ctx, ec2, first, lambda r: r["AvailableInstanceCount"] == 1,
               "the reservation was not released after the group's instance terminated")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
