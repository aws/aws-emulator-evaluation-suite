"""start-instances-on-a-running-instance-reports-running-to-running-and-keeps-its-launch."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-instances-on-a-running-instance-reports-running-to-running-and-keeps-its-launch"
GROUP = "instance-lifecycle"
SERVICES = ["ec2"]

_TAG = [{"Key": "sim2real", "Value": "start-running"}]
_TYPE = "t3.micro"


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


def _after_dependents(delete) -> None:
    """Run ``delete()``, waiting with bounded backoff while a terminated instance's interface lets go."""
    delay = 1.0
    for attempt in range(9):
        try:
            delete()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 8:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _amazon_linux_image(ec2) -> str:
    """The newest available Amazon-owned Amazon Linux 2023 x86_64 EBS image."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "root-device-type", "Values": ["ebs"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert images, "no Amazon Linux 2023 x86_64 EBS image is offered in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _zone_for(ec2, instance_type: str) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [instance_type]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {instance_type!r}"
    return zones[0]


def _instance(ec2, instance_id: str) -> dict:
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


def _until_state(ec2, instance_id: str, want: str, budget_s: float = 600.0) -> dict:
    """Poll DescribeInstances until the instance is in ``want``; raise on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            inst = _instance(ec2, instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            inst = None
        if inst and inst["State"]["Name"] == want:
            return inst
        if time.monotonic() > deadline:
            seen = inst["State"]["Name"] if inst else "not yet visible"
            raise AssertionError(f"instance did not reach {want!r} in {budget_s}s; last {seen!r}")
        time.sleep(2.0)


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _until_state(ec2, instance_id, "terminated")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """StartInstances on an instance that is already running succeeds and reports running as both
    its previous and current state, and the instance keeps its launch time and stays running.
    """
    ec2 = ctx.client("ec2")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.64.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _after_dependents(lambda: ec2.delete_vpc(VpcId=vpc_id)),
                  "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.64.1.0/24",
        AvailabilityZone=_zone_for(ec2, _TYPE),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: _after_dependents(lambda: ec2.delete_subnet(SubnetId=subnet_id)),
                  "InvalidSubnetID.NotFound")
    )

    instance_id = ec2.run_instances(
        ImageId=_amazon_linux_image(ec2),
        InstanceType=_TYPE,
        MinCount=1,
        MaxCount=1,
        SubnetId=subnet_id,
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": _TAG},
            {"ResourceType": "volume", "Tags": _TAG},
        ],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(
        _teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound")
    )

    before = _until_state(ec2, instance_id, "running")

    resp = ec2.start_instances(InstanceIds=[instance_id])
    changes = [
        (c["InstanceId"], c["PreviousState"]["Name"], c["PreviousState"]["Code"],
         c["CurrentState"]["Name"], c["CurrentState"]["Code"])
        for c in resp["StartingInstances"]
    ]
    assert changes == [(instance_id, "running", 16, "running", 16)], (
        "starting a running instance must report one running -> running change (code 16), got "
        f"{[c[1:] for c in changes]!r} for {len(changes)} instance(s)"
    )

    after = _instance(ec2, instance_id)
    assert after["State"] == {"Code": 16, "Name": "running"}, (
        f"the instance must still be running after the start, got {after['State']!r}"
    )
    assert after["LaunchTime"] == before["LaunchTime"], (
        f"a start of a running instance must not relaunch it: launch time {before['LaunchTime']!r} "
        f"became {after['LaunchTime']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
