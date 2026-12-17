"""start-instances-dry-run-answers-dry-run-operation-and-the-instance-stays-stopped."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-instances-dry-run-answers-dry-run-operation-and-the-instance-stays-stopped"
GROUP = "instance-lifecycle"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_DRY_RUN_TEXT = "Request would have succeeded, but DryRun flag is set."


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, it returned {answer!r}")


def _al2023_image(ec2):
    """Newest Amazon-owned Amazon Linux 2023 x86_64 AMI in the region."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert images, "no Amazon Linux 2023 x86_64 image is published in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _subnet_for_type(ec2, net):
    """A subnet of the run network in an available zone that offers the instance type."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    up = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    zones = [z for z in net.availability_zones if z in offered and z in up]
    assert zones, f"no available zone of the network offers {_TYPE}; offered in {sorted(offered)!r}"
    return net.subnets[zones[0]]


def _state(ec2, instance_id):
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0][
        "State"
    ]["Name"]


def _wait_state(ec2, instance_id, wanted, budget_s):
    """Poll DescribeInstances until the instance reports ``wanted``; raise when the budget ends."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        try:
            seen = _state(ec2, instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            seen = None
        if seen == wanted:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance never reached {wanted!r} in {budget_s:.0f}s; last {seen!r}")
        time.sleep(2)


def _terminate(ec2, instance_id):
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    _wait_state(ec2, instance_id, "terminated", 600)


@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """StartInstances with DryRun answers DryRunOperation for a stopped instance and starts nothing,
    while a dry run naming an invalid instance id is still refused as malformed; the same call
    without DryRun then moves the instance from stopped to running.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_StartInstances.html
    """
    ec2 = ctx.client("ec2")
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    wait_s = max(60.0, min(600.0, left / 4))

    subnet = _subnet_for_type(ec2, ctx.network())
    name = ctx.unique_name("sim2real-dryrun-start-")
    marks = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]
    launched = ec2.run_instances(
        ImageId=_al2023_image(ec2),
        InstanceType=_TYPE,
        MinCount=1,
        MaxCount=1,
        NetworkInterfaces=[
            {"DeviceIndex": 0, "SubnetId": subnet, "AssociatePublicIpAddress": False}
        ],
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": marks},
            {"ResourceType": "volume", "Tags": marks},
        ],
    )
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda iid=instance_id: _terminate(ec2, iid))
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), f"instance id has an unexpected form: {instance_id!r}"

    _wait_state(ec2, instance_id, "running", wait_s)
    ec2.stop_instances(InstanceIds=[instance_id])
    _wait_state(ec2, instance_id, "stopped", wait_s)

    dry = _refusal(lambda: ec2.start_instances(InstanceIds=[instance_id], DryRun=True))
    assert dry == ("DryRunOperation", _DRY_RUN_TEXT), f"a dry-run start answered {dry!r}"

    # A start that leaked through the dry run would show pending on the next reads.
    after_dry = [_state(ec2, instance_id)]
    while len(after_dry) < 3:
        time.sleep(2)  # fixed-wait: spaces three reads of a state that must not move
        after_dry.append(_state(ec2, instance_id))
    assert after_dry == ["stopped"] * 3, f"the instance left stopped after a dry-run start: {after_dry!r}"

    # The API reference's example instance id, which EC2 does not accept as an instance id.
    invalid_id = "i-1234567890abcdef0"
    malformed = _refusal(lambda: ec2.start_instances(InstanceIds=[invalid_id], DryRun=True))
    assert malformed == (
        "InvalidInstanceID.Malformed",
        f'Invalid id: "{invalid_id}"',
    ), f"a dry-run start naming an invalid instance id answered {malformed!r}"

    started = ec2.start_instances(InstanceIds=[instance_id])["StartingInstances"]
    assert [s["InstanceId"] for s in started] == [instance_id], (
        f"StartInstances reported instances {[s['InstanceId'] for s in started]!r}"
    )
    assert started[0]["PreviousState"]["Name"] == "stopped", (
        f"the real start reports previous state {started[0]['PreviousState']!r}"
    )
    assert started[0]["CurrentState"]["Name"] in ("pending", "running"), (
        f"the real start reports current state {started[0]['CurrentState']!r}"
    )
    _wait_state(ec2, instance_id, "running", wait_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
