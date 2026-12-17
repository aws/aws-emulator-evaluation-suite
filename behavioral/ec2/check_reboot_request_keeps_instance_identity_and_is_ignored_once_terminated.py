"""reboot-request-keeps-instance-identity-and-is-ignored-once-terminated."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reboot-request-keeps-instance-identity-and-is-ignored-once-terminated"
GROUP = "instance-lifecycle"
SERVICES = ["ec2"]

_INSTANCE_TYPE = "t3.micro"
# A well-formed instance id this account never launched.
_NEVER_LAUNCHED = "i-1234567890abcdef0"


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


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    left = 1200.0 if left is None else left
    return time.monotonic() + max(30.0, min(cap_s, left - 90.0))


def _image(ec2) -> str:
    """The newest Amazon-owned Amazon Linux 2023 x86_64 EBS image in the Region."""
    listed = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "root-device-type", "Values": ["ebs"]},
        ],
    )["Images"]
    assert listed, "the Region lists no Amazon-owned Amazon Linux 2023 x86_64 image"
    return max(listed, key=lambda i: i["CreationDate"])["ImageId"]


def _placement(ctx, ec2) -> str:
    net = ctx.network()
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    healthy = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(Filters=[{"Name": "state", "Values": ["available"]}])[
            "AvailabilityZones"
        ]
    }
    candidates = sorted(z for z in net.subnets if z in offered and z in healthy)
    assert candidates, f"no subnet of the network sits in a zone offering {_INSTANCE_TYPE}: {sorted(net.subnets)!r}"
    return net.subnets[candidates[0]]


def _instance(ec2, instance_id: str) -> dict:
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


def _visible(ec2, instance_id: str) -> dict | None:
    try:
        return _instance(ec2, instance_id)
    except ClientError as exc:
        # A new instance id can read as unknown for a moment after RunInstances returns it.
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return None


def _settle(ctx, ec2, instance_id: str, passing: tuple[str, ...], want: str) -> dict:
    """Poll until the instance is visible and out of the passing states, then require ``want``."""
    end = _deadline(ctx, 600.0)
    inst = _visible(ec2, instance_id)
    while (inst is None or inst["State"]["Name"] in passing) and time.monotonic() < end:
        time.sleep(2)
        inst = _visible(ec2, instance_id)
    assert inst is not None, "the launched instance never became visible to DescribeInstances"
    assert inst["State"]["Name"] == want, f"the instance settled in {inst['State']['Name']!r}, expected {want!r}"
    return inst


def _identity(inst: dict) -> dict:
    root = [m for m in inst["BlockDeviceMappings"] if m["DeviceName"] == inst["RootDeviceName"]]
    return {
        "private_ip": inst["PrivateIpAddress"],
        "enis": sorted(n["NetworkInterfaceId"] for n in inst["NetworkInterfaces"]),
        "root_volume": root[0]["Ebs"]["VolumeId"] if root else None,
        "launch_time": inst["LaunchTime"],
        "subnet": inst["SubnetId"],
    }


@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """After an accepted RebootInstances the instance still reads running with its private address,
    interfaces, root volume and launch time; a terminated instance's reboot is accepted and leaves it
    terminated, while an instance id that never existed is refused.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RebootInstances.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-reboot-")

    launched = ec2.run_instances(
        ImageId=_image(ec2),
        InstanceType=_INSTANCE_TYPE,
        MinCount=1,
        MaxCount=1,
        SubnetId=_placement(ctx, ec2),
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": [{"Key": "sim2real", "Value": label}]},
            {"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": label}]},
        ],
    )
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(
        _teardown(lambda iid=instance_id: ec2.terminate_instances(InstanceIds=[iid]), "InvalidInstanceID.NotFound")
    )
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"RunInstances returned an instance id of shape {instance_id!r}"
    before = _identity(_settle(ctx, ec2, instance_id, ("pending",), "running"))
    assert re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", before["private_ip"]), (
        f"the running instance's private address has shape {before['private_ip']!r}"
    )
    assert before["enis"] and all(re.fullmatch(r"eni-[0-9a-f]{8,17}", e) for e in before["enis"]), (
        f"the running instance lists {len(before['enis'])} interface(s), not all of the eni- form"
    )
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", before["root_volume"] or ""), (
        f"the running instance's root mapping carries a volume id of shape {before['root_volume']!r}"
    )

    queued = ec2.reboot_instances(InstanceIds=[instance_id])
    assert queued["ResponseMetadata"]["HTTPStatusCode"] == 200, f"RebootInstances answered {queued!r}"

    # Three spaced reads: a reboot never takes the instance out of running or swaps what it holds.
    for _ in range(3):
        time.sleep(2)
        now = _instance(ec2, instance_id)
        assert now["State"]["Name"] == "running", (
            f"after a reboot request the instance read {now['State']['Name']!r}, expected 'running'"
        )
        after = _identity(now)
        assert after == before, f"a reboot changed the instance's identity from {before!r} to {after!r}"

    ec2.terminate_instances(InstanceIds=[instance_id])
    gone = _settle(ctx, ec2, instance_id, ("running", "shutting-down"), "terminated")

    ignored = ec2.reboot_instances(InstanceIds=[instance_id])
    assert ignored["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"a reboot of a terminated instance answered {ignored!r}, expected it accepted and ignored"
    )
    for _ in range(3):
        time.sleep(2)
        later = _instance(ec2, instance_id)
        assert later["State"]["Name"] == "terminated", (
            f"after a reboot request the terminated instance read {later['State']['Name']!r}"
        )
        assert later["StateTransitionReason"] == gone["StateTransitionReason"], (
            f"the ignored reboot changed the transition reason to {later['StateTransitionReason']!r}"
        )

    refused = None
    try:
        ec2.reboot_instances(InstanceIds=[_NEVER_LAUNCHED])
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    expected = ("InvalidInstanceID.Malformed", f"The instance ID '{_NEVER_LAUNCHED}' is malformed")
    assert refused == expected, f"a reboot of an instance id never launched answered {refused!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
