"""run-instances-ena-queue-count-over-m8a-xlarge-interface-maximum-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-ena-queue-count-over-m8a-xlarge-interface-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8a.xlarge"
_PER_INTERFACE_MAX = 4
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LIVE_STATES = ["pending", "running", "shutting-down", "stopping", "stopped"]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_when_free(delete, gone: str) -> None:
    """Delete a network resource, waiting out a bounded number of DependencyViolation answers."""
    delay = 2.0
    for attempt in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _zone(ec2) -> str:
    """An available zone in this region that offers the instance type."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    )["InstanceTypeOfferings"]}
    open_zones = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]}
    usable = sorted(offered & open_zones)
    assert usable, f"no available zone offers {_TYPE}: offered {sorted(offered)!r}"
    return usable[0]


def _terminate(ec2, instance_id: str) -> None:
    """Terminate the instance and wait, bounded, until EC2 reports it terminated."""
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    deadline = time.monotonic() + 600
    while True:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        if found[0]["Instances"][0]["State"]["Name"] == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance {instance_id} did not reach terminated within 600 s")
        time.sleep(2)


def _tagged_instances(ec2, marker: str) -> list:
    pages = ec2.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "tag:sim2real", "Values": [marker]},
        {"Name": "instance-state-name", "Values": _LIVE_STATES},
    ])
    return [i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"]]


def _primary_queue_count(ec2, instance_id: str, want: int) -> dict:
    """Poll the instance's primary interface until its attachment reports ``want`` queues."""
    deadline = time.monotonic() + 120
    seen = None
    while True:
        enis = ec2.describe_network_interfaces(Filters=[
            {"Name": "attachment.instance-id", "Values": [instance_id]},
            {"Name": "attachment.device-index", "Values": ["0"]},
        ])["NetworkInterfaces"]
        if enis:
            seen = enis[0]["Attachment"]
            if seen.get("EnaQueueCount") == want:
                return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"primary interface of {instance_id} never reported EnaQueueCount={want}; "
                f"last attachment read {seen!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On m8a.xlarge RunInstances accepts 4 ENA queues on an interface, its documented per-interface
    maximum, and refuses 5 with InvalidParameterValue naming that maximum, launching nothing.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-enaq-run-")
    labels = [{"Key": "sim2real", "Value": marker}]

    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"public AMI parameter gave {ami!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.214.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": labels}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_when_free(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                             "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VPC id {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.214.4.0/24", AvailabilityZone=_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": labels}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_when_free(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                             "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"subnet id {subnet_id!r}"

    def launch(queues: int):
        resp = ec2.run_instances(
            ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1,
            NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id,
                                "EnaQueueCount": queues}],
            TagSpecifications=[{"ResourceType": kind, "Tags": labels}
                               for kind in ("instance", "volume", "network-interface")],
        )
        iid = resp["Instances"][0]["InstanceId"]
        ctx.on_cleanup(_teardown(lambda: _terminate(ec2, iid), "InvalidInstanceID.NotFound"))
        return iid

    over = _PER_INTERFACE_MAX + 1
    got = _refusal(lambda: launch(over))
    expected = (
        "InvalidParameterValue",
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_PER_INTERFACE_MAX}",
    )
    assert got == expected, f"EnaQueueCount={over} on {_TYPE}: expected {expected!r}, got {got!r}"

    stray = _tagged_instances(ec2, marker)
    assert stray == [], f"the refused launch must create no instance, found {stray!r}"

    instance_id = launch(_PER_INTERFACE_MAX)
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), f"instance id {instance_id!r}"
    attachment = _primary_queue_count(ec2, instance_id, _PER_INTERFACE_MAX)
    assert attachment.get("NetworkCardIndex") == 0, (
        f"the primary interface must sit on network card 0, attachment was {attachment!r}"
    )
    deadline = time.monotonic() + 60
    listed = _tagged_instances(ec2, marker)
    while instance_id not in listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _tagged_instances(ec2, marker)
    assert listed == [instance_id], (
        f"the tag filter must list exactly the accepted launch {instance_id!r}, got {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
