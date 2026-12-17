"""reboot-instances-on-a-terminated-instance-is-ignored."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reboot-instances-on-a-terminated-instance-is-ignored"
GROUP = "instance-lifecycle"
SERVICES = ["ec2"]

_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_KIND = "t3.micro"


def _refused(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` meets; raises when the call is accepted instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _launch_subnet(ec2, network) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_KIND]}],
        )["InstanceTypeOfferings"]
    }
    available = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    usable = [z for z in network.availability_zones if z in offered and z in available]
    assert usable, f"none of the zones {network.availability_zones!r} offers {_KIND}"
    return network.subnets[usable[0]]


def _instance(ec2, instance_id: str):
    """The instance's description, or None while it is not yet visible."""
    try:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return res[0]["Instances"][0] if res else None


def _until_state(ctx, ec2, instance_id: str, target: str, cap_s: float = 400.0) -> dict:
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        desc = _instance(ec2, instance_id)
        if desc is not None and desc["State"]["Name"] == target:
            return desc
        if time.monotonic() > deadline:
            last = None if desc is None else desc["State"]["Name"]
            raise AssertionError(f"instance was {last!r} after {cap:.0f}s, never {target!r}")
        time.sleep(2)


def _terminate_and_wait(ctx, ec2, instance_id: str) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    _until_state(ctx, ec2, instance_id, "terminated", cap_s=300.0)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RebootInstances on an owned instance that has terminated is accepted and ignored: the
    instance stays terminated, while an id that was never issued is still refused as not found.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RebootInstances.html
    """
    ec2 = ctx.client("ec2")
    subnet = _launch_subnet(ec2, ctx.network())
    label = ctx.unique_name("sim2real-reboot-term-")
    tag_list = [{"Key": "sim2real", "Value": label}, {"Key": "Name", "Value": label}]
    started = ec2.run_instances(
        ImageId=_IMAGE, InstanceType=_KIND, MinCount=1, MaxCount=1, SubnetId=subnet,
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": tag_list},
            {"ResourceType": "volume", "Tags": tag_list},
        ],
    )["Instances"]
    instance_id = started[0]["InstanceId"]
    ctx.on_cleanup(lambda iid=instance_id: _terminate_and_wait(ctx, ec2, iid))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id has shape {instance_id!r}"
    _until_state(ctx, ec2, instance_id, "running")

    ec2.terminate_instances(InstanceIds=[instance_id])
    _until_state(ctx, ec2, instance_id, "terminated", cap_s=300.0)

    answer = ec2.reboot_instances(InstanceIds=[instance_id])
    status = answer["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"rebooting the terminated instance answered HTTP {status!r}"

    still = _instance(ec2, instance_id)
    final = None if still is None else still["State"]["Name"]
    assert final == "terminated", f"after the reboot request the terminated instance reads {final!r}"

    never = "i-0b0000000000feed1"
    got = _refused(lambda: ec2.reboot_instances(InstanceIds=[never]))
    want = ("InvalidInstanceID.NotFound", f"The instance ID '{never}' does not exist")
    assert got == want, f"rebooting a never-issued id answered {got!r}, not {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
