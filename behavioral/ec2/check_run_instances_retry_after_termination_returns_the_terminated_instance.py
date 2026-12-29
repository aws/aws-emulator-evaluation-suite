"""run-instances-retry-after-termination-returns-the-terminated-instance."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-retry-after-termination-returns-the-terminated-instance"
GROUP = "idempotency"
SERVICES = ["ec2"]

_TYPE = "t3.micro"


def _al2023_image(ec2) -> str:
    """The newest Amazon-owned Amazon Linux 2023 x86_64 EBS image."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "root-device-type", "Values": ["ebs"]},
        ],
    )["Images"]
    assert images, "no Amazon-owned Amazon Linux 2023 x86_64 image is listed in this Region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _subnet_for_type(ec2, net) -> str:
    """A subnet of the run network whose zone offers the instance type."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_TYPE}; offered zones {sorted(offered)!r}"
    return net.subnets[zones[0]]


def _state(ec2, instance_id: str) -> str:
    reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    return reservations[0]["Instances"][0]["State"]["Name"]


def _wait_terminated(ec2, instance_id: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            last = _state(ec2, instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            last = "not-visible"
        if last == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {last!r} after {budget_s:.0f}s of polling")
        time.sleep(2)


def _terminate(ec2, instance_id: str) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
    _wait_terminated(ec2, instance_id, 240.0)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A RunInstances retry under the client token of an instance that has since terminated
    answers with that same reservation and instance, now terminated, and launches nothing new.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    subnet = _subnet_for_type(ec2, ctx.network())
    image = _al2023_image(ec2)
    token = ctx.unique_name("sim2real-behav-tok-")

    def launch():
        return ec2.run_instances(
            ImageId=image,
            InstanceType=_TYPE,
            MinCount=1,
            MaxCount=1,
            SubnetId=subnet,
            ClientToken=token,
            TagSpecifications=[
                {"ResourceType": "instance", "Tags": [{"Key": "sim2real", "Value": CHECK}]},
                {"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": CHECK}]},
            ],
        )

    first = launch()
    first_id = first["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda iid=first_id: _terminate(ec2, iid))
    assert first_id.startswith("i-"), f"RunInstances returned instance id {first_id!r}"

    ec2.terminate_instances(InstanceIds=[first_id])
    left = ctx.time_left()
    left = 900.0 if left is None else left
    _wait_terminated(ec2, first_id, max(30.0, min(600.0, left - 300.0)))

    again = launch()
    seen = [(i["InstanceId"], i["State"]["Name"], i["ClientToken"]) for i in again["Instances"]]
    assert seen == [(first_id, "terminated", token)], (
        f"the retry after termination answered instances {seen!r}"
    )
    assert again["ReservationId"] == first["ReservationId"], (
        f"the retry answered reservation {again['ReservationId']!r}, "
        f"not the first launch's {first['ReservationId']!r}"
    )

    holders = [
        (i["InstanceId"], i["State"]["Name"])
        for r in ec2.describe_instances(
            Filters=[{"Name": "client-token", "Values": [token]}]
        )["Reservations"]
        for i in r["Instances"]
    ]
    assert holders == [(first_id, "terminated")], (
        f"instances holding the token after the retry: {holders!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
