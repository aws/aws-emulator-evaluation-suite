"""launch-template-group-target-runs-in-the-groups-reservation."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-group-target-runs-in-the-groups-reservation"
GROUP = "capacity-reservation-group"
SERVICES = ["ec2", "resource-groups"]

_TYPE = "t3.micro"
_AMI = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_POOL = [
    {"Type": "AWS::EC2::CapacityReservationPool"},
    {"Type": "AWS::ResourceGroups::Generic",
     "Parameters": [{"Name": "allowed-resource-types", "Values": ["AWS::EC2::CapacityReservation"]}]},
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what: str, budget_s: float, pause_s: float = 2.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 180.0))


def _spec(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]


def _instance(ec2, iid: str):
    """The instance, or None while DescribeInstances does not know it yet."""
    try:
        res = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return res[0]["Instances"][0] if res else None


def _terminate(ctx, ec2, iid: str) -> None:
    ec2.terminate_instances(InstanceIds=[iid])
    _until(lambda: _instance(ec2, iid), lambda i: i is not None and i["State"]["Name"] == "terminated",
           "instance terminated", _cap(ctx, 300.0), 3.0)


def _delete_subnet(ec2, subnet: str) -> None:
    """Delete the subnet, waiting out the short hold a terminated instance's interface keeps."""
    for attempt in range(8):
        try:
            ec2.delete_subnet(SubnetId=subnet)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 30.0))


def _zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"] if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {_TYPE}; offered in {sorted(offered)!r}"
    return usable[0]


def _available(ec2, cr_id: str) -> int:
    return ec2.describe_capacity_reservations(
        CapacityReservationIds=[cr_id])["CapacityReservations"][0]["AvailableInstanceCount"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An instance launched from a template whose capacity target is a reservation group runs
    in the group's targeted reservation, using its capacity until the instance terminates.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/cr-groups-launch.html
    """
    ec2 = ctx.client("ec2")
    rg = ctx.client("resource-groups")
    name = ctx.unique_name("sim2real-xsvc-crgroup-")
    zone = _zone(ec2)

    vpc = ec2.create_vpc(CidrBlock="10.47.0.0/16", TagSpecifications=_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned {vpc!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.47.8.0/24", AvailabilityZone=zone,
                               TagSpecifications=_spec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _delete_subnet(ec2, subnet), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"CreateSubnet returned {subnet!r}"

    cr = ec2.create_capacity_reservation(
        InstanceType=_TYPE, InstancePlatform="Linux/UNIX", AvailabilityZone=zone, InstanceCount=1,
        InstanceMatchCriteria="targeted", EndDateType="unlimited",
        TagSpecifications=_spec("capacity-reservation", name))["CapacityReservation"]
    cr_id = cr["CapacityReservationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.cancel_capacity_reservation(CapacityReservationId=cr_id),
                             "InvalidCapacityReservationId.NotFound"))
    assert re.fullmatch(r"cr-[0-9a-f]{17}", cr_id), f"CreateCapacityReservation returned {cr_id!r}"

    group_arn = rg.create_group(Name=name, Configuration=_POOL, Tags={"sim2real": CHECK})["Group"]["GroupArn"]
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(Group=group_arn), "NotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:resource-groups:{re.escape(ctx.region)}:{ctx.account}:group/"
                        rf"{re.escape(name)}", group_arn), f"CreateGroup returned {group_arn!r}"
    added = rg.group_resources(Group=group_arn, ResourceArns=[cr["CapacityReservationArn"]])
    assert added["Succeeded"] == [cr["CapacityReservationArn"]], f"GroupResources answered {added!r}"
    members = _until(
        lambda: [r["Identifier"]["ResourceArn"] for r in rg.list_group_resources(Group=group_arn)["Resources"]],
        lambda arns: cr["CapacityReservationArn"] in arns, "reservation listed in the group", 60.0)
    assert members == [cr["CapacityReservationArn"]], f"group lists {len(members)} member(s)"

    target = {"CapacityReservationTarget": {"CapacityReservationResourceGroupArn": group_arn}}
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": _AMI, "InstanceType": _TYPE, "CapacityReservationSpecification": target},
        TagSpecifications=_spec("launch-template", name))["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", lt_id), f"CreateLaunchTemplate returned {lt_id!r}"
    stored = ec2.describe_launch_template_versions(LaunchTemplateId=lt_id)["LaunchTemplateVersions"][0]
    assert stored["LaunchTemplateData"].get("CapacityReservationSpecification") == target, (
        f"template version holds {stored['LaunchTemplateData'].get('CapacityReservationSpecification')!r}"
    )
    assert _available(ec2, cr_id) == 1, "the reservation was not free before the launch"

    iid = ec2.run_instances(MinCount=1, MaxCount=1, SubnetId=subnet, LaunchTemplate={"LaunchTemplateId": lt_id},
                            TagSpecifications=_spec("instance", name))["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ctx, ec2, iid), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{17}", iid), f"RunInstances returned {iid!r}"
    # A group-targeted instance may start on on-demand capacity and be matched into the reservation after.
    inst = _until(lambda: _instance(ec2, iid),
                  lambda i: i is not None and i["State"]["Name"] == "running" and i.get("CapacityReservationId") == cr_id,
                  "instance running in the group's reservation", _cap(ctx, 600.0), 5.0)
    assert inst["CapacityReservationSpecification"] == target, (
        f"instance capacity specification is {inst['CapacityReservationSpecification']!r}"
    )
    used = _until(lambda: _available(ec2, cr_id), lambda n: n == 0, "reservation capacity used", 120.0)
    assert used == 0, f"reservation still reports {used} free slot(s)"

    _terminate(ctx, ec2, iid)
    freed = _until(lambda: _available(ec2, cr_id), lambda n: n == 1, "reservation capacity released",
                   _cap(ctx, 300.0), 3.0)
    assert freed == 1, f"after termination the reservation reports {freed} free slot(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
