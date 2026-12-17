"""delete-fleets-instant-fleet-without-termination-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-fleets-instant-fleet-without-termination-rejected"
GROUP = "fleet-lifecycle"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_INSTANCE_GONE = "InvalidInstanceID.NotFound"
_TEMPLATE_GONE = "InvalidLaunchTemplateId.NotFound"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, *, limit_s: float, what: str):
    """Read until ``done`` holds, at most ``limit_s`` seconds; raise naming the last read."""
    deadline = time.monotonic() + limit_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {limit_s:.0f}s waiting for {what}; last read {value!r}")
        time.sleep(2.0)


def _image(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "Amazon publishes no available al2023 x86_64 image in this Region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _subnet(ec2, net) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_TYPE}; offerings were {sorted(offered)!r}"
    return net.subnets[zones[0]]


def _state(ec2, instance_id: str) -> str:
    """The instance's state name; a new id the describe does not see yet reads as not visible."""
    try:
        found = [i for r in ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
                 for i in r["Instances"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _INSTANCE_GONE:
            return "not visible"
        raise
    assert len(found) == 1, f"describing {instance_id} by id returned {len(found)} instances"
    return found[0]["State"]["Name"]


def _fleet_state(ec2, fleet_id: str) -> str:
    fleets = ec2.describe_fleets(FleetIds=[fleet_id])["Fleets"]
    assert len(fleets) == 1, f"describing {fleet_id} by id returned {len(fleets)} fleets"
    return fleets[0]["FleetState"]


def _delete_fleet(ec2, fleet_id: str, done: dict):
    """Delete the fleet with its instances unless the check already did."""
    def undo() -> None:
        if done.get("deleted"):
            return
        answer = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=True)
        failed = answer.get("UnsuccessfulFleetDeletions", [])
        if failed and failed[0]["Error"]["Code"] != "fleetIdDoesNotExist":
            raise AssertionError(f"deleting {fleet_id} failed: {failed!r}")

    return undo


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteFleets keeping the instances of an instant fleet is refused per fleet and leaves the
    fleet active with its instance running; the same delete with termination ends both.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/delete-fleet.html
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    label = ctx.unique_name("sim2real-instantdel-")
    marks = [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]

    template_id = ec2.create_launch_template(
        LaunchTemplateName=label,
        LaunchTemplateData={
            "ImageId": _image(ec2),
            "InstanceType": _TYPE,
            "SecurityGroupIds": [net.security_group_id],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": marks}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                             _TEMPLATE_GONE))
    assert template_id.startswith("lt-"), f"a launch template id starts with 'lt-'; got {template_id!r}"

    made = ec2.create_fleet(
        Type="instant",
        LaunchTemplateConfigs=[{
            "LaunchTemplateSpecification": {"LaunchTemplateId": template_id, "Version": "$Latest"},
            "Overrides": [{"SubnetId": _subnet(ec2, net)}],
        }],
        TargetCapacitySpecification={"TotalTargetCapacity": 1, "DefaultTargetCapacityType": "on-demand"},
        TagSpecifications=[{"ResourceType": "fleet", "Tags": marks},
                           {"ResourceType": "instance", "Tags": marks}],
    )
    fleet_id = made["FleetId"]
    done: dict = {}
    ctx.on_cleanup(_delete_fleet(ec2, fleet_id, done))
    launched = [i for entry in made.get("Instances", []) for i in entry.get("InstanceIds", [])]
    for instance_id in launched:
        ctx.on_cleanup(_teardown(lambda iid=instance_id: ec2.terminate_instances(InstanceIds=[iid]),
                                 _INSTANCE_GONE))
    assert fleet_id.startswith("fleet-"), f"a fleet id starts with 'fleet-'; got {fleet_id!r}"
    assert made.get("Errors") == [] and len(launched) == 1, (
        f"an instant fleet of capacity 1 launches one instance; errors {made.get('Errors')!r}, "
        f"instances {launched!r}"
    )
    instance_id = launched[0]
    assert instance_id.startswith("i-"), f"a fleet's instance id starts with 'i-'; got {instance_id!r}"
    _wait_for(lambda: _state(ec2, instance_id), lambda s: s == "running",
              limit_s=300.0, what=f"the fleet's instance {instance_id} to be running")

    kept = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=False)
    assert kept.get("SuccessfulFleetDeletions") == [], (
        f"keeping an instant fleet's instances must delete nothing; it reported "
        f"{kept.get('SuccessfulFleetDeletions')!r}"
    )
    failed = [(f["FleetId"], f["Error"]["Code"], f["Error"]["Message"])
              for f in kept.get("UnsuccessfulFleetDeletions", [])]
    want = [(fleet_id, "NoTerminateInstancesNotSupported",
             "NoTerminateInstances option is not supported for instant fleet")]
    assert failed == want, f"the refusal is reported per fleet as {want!r}; got {failed!r}"

    standing = _fleet_state(ec2, fleet_id)
    assert standing == "active", f"the refused delete must leave the fleet active; it reads {standing!r}"
    alive = _state(ec2, instance_id)
    assert alive == "running", f"the refused delete must leave {instance_id} running; it reads {alive!r}"

    ended = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=True)
    done["deleted"] = True
    assert ended.get("UnsuccessfulFleetDeletions") == [], (
        f"deleting with termination must succeed; failures {ended.get('UnsuccessfulFleetDeletions')!r}"
    )
    gone = [d["FleetId"] for d in ended["SuccessfulFleetDeletions"]]
    assert gone == [fleet_id], f"the delete with termination must name {fleet_id}; it named {gone!r}"
    ending = _wait_for(lambda: _fleet_state(ec2, fleet_id),
                       lambda s: s in ("deleted_terminating", "deleted"),
                       limit_s=120.0, what=f"{fleet_id} to read deleted")
    assert ending in ("deleted_terminating", "deleted"), f"the deleted fleet reads {ending!r}"
    final = _wait_for(lambda: _state(ec2, instance_id), lambda s: s == "terminated",
                      limit_s=600.0, what=f"{instance_id} to terminate with its fleet")
    assert final == "terminated", f"the fleet's instance ended {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
