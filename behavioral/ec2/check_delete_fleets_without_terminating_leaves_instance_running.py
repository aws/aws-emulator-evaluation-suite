"""delete-fleets-without-terminating-leaves-instance-running."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-fleets-without-terminating-leaves-instance-running"
GROUP = "fleet"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _settle(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _tags(kind: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}


def _base_image(ec2) -> str:
    """The newest AWS-published Amazon Linux 2023 x86_64 image."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "no AWS-published Amazon Linux 2023 x86_64 image in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _fleet_state(ec2, fleet_id: str) -> str:
    fleets = ec2.describe_fleets(FleetIds=[fleet_id])["Fleets"]
    return fleets[0]["FleetState"] if fleets else "absent"


def _fleet_instances(ec2, fleet_id: str) -> list:
    return [i["InstanceId"] for i in ec2.describe_fleet_instances(FleetId=fleet_id)["ActiveInstances"]]


def _instance_state(ec2, instance_id: str) -> str:
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "absent"
        raise
    return found[0]["Instances"][0]["State"]["Name"] if found else "absent"


def _end_fleet(ec2, fleet_id: str) -> None:
    """Delete the fleet with its instances if it is still live; a deleted fleet needs nothing."""
    if _fleet_state(ec2, fleet_id) in ("submitted", "active", "modifying"):
        answer = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=True)
        if answer["UnsuccessfulFleetDeletions"]:
            raise AssertionError(f"fleet delete failed: {answer['UnsuccessfulFleetDeletions']!r}")


def _end_instances(ec2, fleet_id: str, known: list) -> None:
    """Terminate every instance the fleet launched and wait until each is terminated."""
    ids = set(known)
    if _fleet_state(ec2, fleet_id) != "absent":
        ids.update(_fleet_instances(ec2, fleet_id))
    live = [i for i in sorted(ids) if _instance_state(ec2, i) not in ("terminated", "absent")]
    if live:
        ec2.terminate_instances(InstanceIds=live)
    for instance_id in live:
        _settle(lambda i=instance_id: _instance_state(ec2, i),
                lambda s: s in ("terminated", "absent"), 300, f"instance {instance_id} terminated")


def _drop(fn, *gone: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone:
            raise


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a maintain fleet with TerminateInstances false moves it from active to
    deleted_running, and the instance it launched keeps running until it is terminated.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/delete-fleet.html
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [_TYPE]}]
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_TYPE}: {net.availability_zones!r}"

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-fleet-keep-"),
        Description="sim2real fleet instance, no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[_tags("security-group")],
    )["GroupId"]
    ctx.on_cleanup(lambda: _drop(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group_id), "CreateSecurityGroup returned a GroupId not shaped sg-<hex>"

    template_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-fleet-keep-"),
        LaunchTemplateData={
            "ImageId": _base_image(ec2),
            "InstanceType": _TYPE,
            "SecurityGroupIds": [group_id],
            "TagSpecifications": [_tags("instance"), _tags("volume")],
        },
        TagSpecifications=[_tags("launch-template")],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _drop(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                                 "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(r"lt-[0-9a-f]{8,17}", template_id), (
        "CreateLaunchTemplate returned a LaunchTemplateId not shaped lt-<hex>"
    )

    fleet_id = ec2.create_fleet(
        Type="maintain",
        LaunchTemplateConfigs=[{
            "LaunchTemplateSpecification": {"LaunchTemplateId": template_id, "Version": "$Latest"},
            "Overrides": [{"SubnetId": net.subnets[zones[0]]}],
        }],
        TargetCapacitySpecification={"TotalTargetCapacity": 1, "DefaultTargetCapacityType": "on-demand"},
        TagSpecifications=[_tags("fleet")],
    )["FleetId"]
    launched: list = []
    ctx.on_cleanup(lambda: _end_instances(ec2, fleet_id, launched))
    ctx.on_cleanup(lambda: _end_fleet(ec2, fleet_id))
    assert re.fullmatch(f"fleet-{_UUID}", fleet_id), "CreateFleet returned a FleetId not shaped fleet-<uuid>"

    _settle(lambda: _fleet_state(ec2, fleet_id), lambda s: s == "active", 180, "fleet active")
    launched.extend(_settle(lambda: _fleet_instances(ec2, fleet_id), lambda ids: len(ids) == 1,
                            300, "one fleet instance"))
    instance_id = launched[0]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        "DescribeFleetInstances listed an InstanceId not shaped i-<hex>"
    )
    state = _settle(lambda: _instance_state(ec2, instance_id),
                    lambda s: s in ("running", "terminated", "absent"), 300, "instance running")
    assert state == "running", f"the fleet's instance settled in {state!r}, expected 'running'"

    answer = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=False)
    assert answer["UnsuccessfulFleetDeletions"] == [], (
        f"the delete reported failures: {answer['UnsuccessfulFleetDeletions']!r}"
    )
    deleted = answer["SuccessfulFleetDeletions"]
    assert [d["FleetId"] for d in deleted] == [fleet_id], "the delete did not report the fleet it was given"
    moved = (deleted[0]["PreviousFleetState"], deleted[0]["CurrentFleetState"])
    assert moved == ("active", "deleted_running"), f"the delete moved the fleet {moved!r}"

    fleet_now = _settle(lambda: _fleet_state(ec2, fleet_id), lambda s: s == "deleted_running",
                        120, "fleet deleted_running")
    assert fleet_now == "deleted_running", f"DescribeFleets reads {fleet_now!r}"
    kept = _instance_state(ec2, instance_id)
    assert kept == "running", f"the instance of a fleet deleted without terminating is {kept!r}"

    ec2.terminate_instances(InstanceIds=[instance_id])
    final = _settle(lambda: _instance_state(ec2, instance_id),
                    lambda s: s in ("terminated", "absent"), 300, "instance terminated")
    assert final in ("terminated", "absent"), f"the instance ended {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
