"""ena-queues-m6id-4xlarge-above-16-per-interface-or-64-per-card-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queues-m6id-4xlarge-above-16-per-interface-or-64-per-card-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m6id.4xlarge"
_PER_INTERFACE = 16
_CARD_POOL = 64
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _refusal(fn) -> tuple[str, str]:
    """Code and message of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {got!r}")


def _drop(undo, *gone: str):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _go


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _eni_status(ec2, eni: str) -> str:
    return ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0][
        "Status"
    ]


def _await_available(ec2, eni: str, budget_s: float = 180.0) -> None:
    """Poll a network interface until it is detached and available."""
    deadline = time.monotonic() + budget_s
    while True:
        status = _eni_status(ec2, eni)
        if status == "available":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"interface still {status!r} after {budget_s}s")
        time.sleep(2)


def _delete_eni(ec2, eni: str) -> None:
    _await_available(ec2, eni)
    ec2.delete_network_interface(NetworkInterfaceId=eni)


def _queue_counts(ec2, instance_id: str) -> dict[int, int]:
    """Device index to configured ENA queue count, read from DescribeInstances."""
    inst = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    return {
        n["Attachment"]["DeviceIndex"]: n["Attachment"].get("EnaQueueCount")
        for n in inst["NetworkInterfaces"]
        if n["Attachment"]["Status"] == "attached"
    }


def _await_counts(ec2, instance_id: str, want: dict[int, int], budget_s: float = 120.0):
    deadline = time.monotonic() + budget_s
    while True:
        got = _queue_counts(ec2, instance_id)
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"queue counts by device index were {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """On m6id.4xlarge an interface takes at most 16 ENA queues and network card 0 at most 64 in all:
    17 is refused at launch and a fifth interface that would bring the card to 65 is refused at attach.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    label = ctx.unique_name("sim2real-enaq-")
    tag = [{"Key": "sim2real", "Value": label}]

    vpc = ec2.create_vpc(
        CidrBlock="10.64.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_drop(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))

    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"

    def stage(index: int) -> tuple[str, list[str]]:
        """A subnet in the index-th usable zone with four detached interfaces of its own."""
        subnet = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.64.{8 + index}.0/24", AvailabilityZone=zones[index],
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _drop(lambda s=subnet: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")
        )
        # Interfaces exist before the instance so their deletes run after it is terminated.
        nics = []
        for _ in range(4):
            eni = ec2.create_network_interface(
                SubnetId=subnet, Description=f"{label} spare",
                TagSpecifications=[{"ResourceType": "network-interface", "Tags": tag}],
            )["NetworkInterface"]["NetworkInterfaceId"]
            ctx.on_cleanup(
                _drop(lambda e=eni: _delete_eni(ec2, e), "InvalidNetworkInterfaceID.NotFound")
            )
            nics.append(eni)
        return subnet, nics

    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    launch_tags = [
        {"ResourceType": "instance", "Tags": tag},
        {"ResourceType": "volume", "Tags": tag},
        {"ResourceType": "network-interface", "Tags": tag},
    ]

    def launch(subnet: str, queues: int):
        return ec2.run_instances(
            ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1,
            NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "EnaQueueCount": queues,
                                "DeleteOnTermination": True}],
            TagSpecifications=launch_tags,
        )

    subnet, spare = stage(0)
    code, msg = _refusal(lambda: launch(subnet, _PER_INTERFACE + 1))
    assert code == "InvalidParameterValue", f"launch with 17 queues refused with {code!r}"
    assert msg == (
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_PER_INTERFACE}"
    ), f"launch with 17 queues refused with message {msg!r}"
    leaked = [
        i["InstanceId"]
        for r in ec2.describe_instances(
            Filters=[{"Name": "tag:sim2real", "Values": [label]}]
        )["Reservations"]
        for i in r["Instances"]
    ]
    assert leaked == [], f"the refused launch left instances tagged with this run: {len(leaked)}"

    # Zone capacity for a size comes and goes; the next offered zone is tried on that code only.
    instance = None
    for index in range(len(zones)):
        if index:
            subnet, spare = stage(index)
        try:
            instance = launch(subnet, _PER_INTERFACE)["Instances"][0]["InstanceId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientInstanceCapacity":
                raise
            continue
        ctx.on_cleanup(_drop(lambda i=instance: _terminate(ec2, i), "InvalidInstanceID.NotFound"))
        break
    assert instance, f"no capacity for {_TYPE} in any of {zones!r}"
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    _await_counts(ec2, instance, {0: _PER_INTERFACE})

    attachments = {}
    for idx, eni in enumerate(spare[:3], start=1):
        attachments[eni] = ec2.attach_network_interface(
            NetworkInterfaceId=eni, InstanceId=instance, DeviceIndex=idx,
            NetworkCardIndex=0, EnaQueueCount=_PER_INTERFACE,
        )["AttachmentId"]
    # Four interfaces at 16 fill the 64-queue pool exactly.
    full = {i: _PER_INTERFACE for i in range(4)}
    _await_counts(ec2, instance, full)

    def attach_fifth():
        return ec2.attach_network_interface(
            NetworkInterfaceId=spare[3], InstanceId=instance, DeviceIndex=4,
            NetworkCardIndex=0, EnaQueueCount=1,
        )

    code, msg = _refusal(attach_fifth)
    assert code == "InvalidParameterValue", f"attach over the card pool refused with {code!r}"
    assert msg == (
        "The sum of ENA queue counts for all interfaces on network card 0 exceeds the maximum "
        f"allowed value of {_CARD_POOL}"
    ), f"attach over the card pool refused with message {msg!r}"
    status = _eni_status(ec2, spare[3])
    assert status == "available", f"the refused interface reads {status!r}, not 'available'"
    _await_counts(ec2, instance, full)

    # Free 16 queues, then the identical one-queue attach fits within the pool.
    ec2.detach_network_interface(AttachmentId=attachments[spare[2]])
    _await_available(ec2, spare[2])
    attach_fifth()
    after = {0: _PER_INTERFACE, 1: _PER_INTERFACE, 2: _PER_INTERFACE, 4: 1}
    _await_counts(ec2, instance, after)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
