"""run-instances-m8gb-xlarge-ena-queue-count-above-interface-maximum-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-m8gb-xlarge-ena-queue-count-above-interface-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
_TYPE = "m8gb.xlarge"
_PER_INTERFACE_MAX = 4


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) of the ClientError ``fn`` raises; returning normally is a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _undo(fn, *gone: str):
    """A cleanup calling ``fn`` that treats only the ``gone`` codes as already deleted."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _offering_zones(ec2) -> list[str]:
    offers = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    )["InstanceTypeOfferings"]}
    live = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]}
    zones = sorted(offers & live)
    assert zones, f"no available zone offers {_TYPE}: offerings {sorted(offers)!r}"
    return zones


def _launch(ec2, ami: str, subnet: str, queues: int, tag: list) -> str:
    return ec2.run_instances(
        ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "EnaQueueCount": queues}],
        TagSpecifications=[{"ResourceType": rt, "Tags": tag}
                           for rt in ("instance", "volume", "network-interface")],
    )["Instances"][0]["InstanceId"]


def _end(ec2, instance_id: str) -> None:
    """Terminate ``instance_id`` from any state; poll up to 300 s until it reads terminated."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    deadline = time.monotonic() + 300
    while True:
        resv = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        state = resv[0]["Instances"][0]["State"]["Name"] if resv else "terminated"
        if state == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {state!r} 300 s after terminate")
        time.sleep(2)


def _tagged(ec2, marker: str) -> list[str]:
    """Instance ids, in any state but terminated, carrying the sim2real tag value ``marker``."""
    pages = ec2.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "tag:sim2real", "Values": [marker]},
        {"Name": "instance-state-name",
         "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]},
    ])
    return [i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"]]


def _primary_queues(ec2, instance_id: str):
    """The primary interface's EnaQueueCount, polled until reported; None on timeout."""
    deadline = time.monotonic() + 120
    while True:
        try:
            resv = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        except ClientError as exc:
            # A just-launched id can read as unknown for a moment.
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            resv = []
        nics = resv[0]["Instances"][0].get("NetworkInterfaces", []) if resv else []
        primary = [n["Attachment"] for n in nics if n["Attachment"]["DeviceIndex"] == 0]
        count = primary[0].get("EnaQueueCount") if primary else None
        if count is not None or time.monotonic() > deadline:
            return count
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """RunInstances launches an m8gb.xlarge whose primary interface asks for 4 ENA queues, the
    type's per-interface maximum, and refuses 8 without launching anything.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    accepted = ctx.unique_name("sim2real-enaqgb-")
    refused = ctx.unique_name("sim2real-enaqgb-over-")

    vpc = ec2.create_vpc(
        CidrBlock="10.94.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc",
                            "Tags": [{"Key": "sim2real", "Value": accepted}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))

    instance, subnet, short = None, None, []
    # Capacity differs by zone, so each offering zone gets one launch until one succeeds.
    for n, zone in enumerate(_offering_zones(ec2)):
        subnet = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.94.{n}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet",
                                "Tags": [{"Key": "sim2real", "Value": accepted}]}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_undo(lambda s=subnet: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
        try:
            instance = _launch(ec2, ami, subnet, _PER_INTERFACE_MAX,
                               [{"Key": "sim2real", "Value": accepted}])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientInstanceCapacity":
                raise
            short.append(zone)
            continue
        ctx.on_cleanup(_undo(lambda i=instance: _end(ec2, i), "InvalidInstanceID.NotFound"))
        break
    assert instance, f"no zone had {_TYPE} capacity; refused in {short!r}"
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance), f"instance id {instance!r}"

    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    queues = _primary_queues(ec2, instance)
    assert queues == _PER_INTERFACE_MAX, (
        f"the launched instance's primary interface reports {queues!r} ENA queues, "
        f"expected {_PER_INTERFACE_MAX}")

    over = 2 * _PER_INTERFACE_MAX
    code, message = _refusal(lambda: _launch(ec2, ami, subnet, over,
                                             [{"Key": "sim2real", "Value": refused}]))
    expected = ("The ENA queue count for an interface on network card 0 exceeds the maximum "
                f"allowed value of {_PER_INTERFACE_MAX}")
    assert (code, message) == ("InvalidParameterValue", expected), (
        f"a launch asking for {over} ENA queues was refused with {code!r}: {message!r}")

    stray = _tagged(ec2, refused)
    for leaked in stray:
        ctx.on_cleanup(_undo(lambda i=leaked: _end(ec2, i), "InvalidInstanceID.NotFound"))
    assert stray == [], f"the refused launch left {len(stray)} instance(s) behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
