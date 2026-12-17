"""attach-network-interface-ena-queue-count-above-instance-maximum-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attach-network-interface-ena-queue-count-above-instance-maximum-rejected"
GROUP = "ena-queue-limits"
SERVICES = ["ec2"]

_TYPE = "m6i.large"
_MAX_PER_INTERFACE = 2


def _refused(fn):
    """``(code, message)`` of a call that must be refused; a success raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _poll(read, done, what, budget_s):
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _budget(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _teardown(undo, *not_found):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zone(ec2):
    offers = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    ready = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offers
    )
    assert ready, f"no available zone offers {_TYPE}; offered in {sorted(offers)!r}"
    return ready[0]


def _image(ec2):
    listed = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert listed, "no available Amazon Linux 2023 x86_64 image is published here"
    chosen = max(listed, key=lambda i: i["CreationDate"])["ImageId"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", chosen), f"the image id read back is {chosen!r}"
    return chosen


def _instance(ec2, instance_id):
    """The instance, or None while a just-launched id is not yet visible to reads."""
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return found[0]["Instances"][0] if found else None


def _state(instance):
    return None if instance is None else instance["State"]["Name"]


def _queues_by_device(instance):
    return {
        n["Attachment"]["DeviceIndex"]: n["Attachment"].get("EnaQueueCount")
        for n in instance.get("NetworkInterfaces", [])
    }


def _terminate(ec2, instance_id, budget_s):
    # A just-launched id can be unknown to the API for a moment; retry a bounded number of times.
    for attempt in range(8):
        try:
            ec2.terminate_instances(InstanceIds=[instance_id])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    _poll(
        lambda: _state(_instance(ec2, instance_id)),
        lambda s: s == "terminated",
        "instance terminated",
        budget_s,
    )


def _delete_interface(ec2, eni_id, budget_s):
    # A secondary interface detaches when its instance terminates; it is deletable once available.
    _poll(
        lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0][
            "Status"
        ],
        lambda s: s == "available",
        "network interface available",
        budget_s,
    )
    ec2.delete_network_interface(NetworkInterfaceId=eni_id)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An m6i.large keeps the ENA queue count its launch chose, refuses to attach an interface with
    more than 2 queues and leaves it detached, then attaches it with 2 and reports that count.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    tag_value = ctx.unique_name("sim2real-behav-enaatt-")
    tags_ = [{"Key": "sim2real", "Value": tag_value}, {"Key": "Name", "Value": tag_value}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.67.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tags_}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"the created VPC id is {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.67.4.0/24",
        AvailabilityZone=_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tags_}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"the created subnet id is {subnet_id!r}"

    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id,
        Description=tag_value,
        TagSpecifications=[{"ResourceType": "network-interface", "Tags": tags_}],
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(
        _teardown(
            lambda: _delete_interface(ec2, eni_id, _budget(ctx, 300.0)),
            "InvalidNetworkInterfaceID.NotFound",
        )
    )
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni_id), f"the created interface id is {eni_id!r}"

    # One queue on the primary interface, below the type's default of 2, so the read-back
    # can only match if the launch recorded the requested count.
    instance_id = ec2.run_instances(
        ImageId=_image(ec2),
        InstanceType=_TYPE,
        MinCount=1,
        MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id, "EnaQueueCount": 1}],
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": tags_},
            {"ResourceType": "volume", "Tags": tags_},
            {"ResourceType": "network-interface", "Tags": tags_},
        ],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(
        _teardown(
            lambda: _terminate(ec2, instance_id, _budget(ctx, 300.0)),
        )
    )
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"the launched instance id is {instance_id!r}"

    running = _poll(
        lambda: _instance(ec2, instance_id),
        lambda i: _state(i) == "running",
        "instance running",
        _budget(ctx, 600.0),
    )
    assert _queues_by_device(running) == {0: 1}, (
        f"the launched instance reports ENA queues by device {_queues_by_device(running)!r}, "
        "expected {0: 1}"
    )

    # Counts must be powers of two, so the next legal count above the maximum is double it.
    refusal = _refused(
        lambda: ec2.attach_network_interface(
            NetworkInterfaceId=eni_id,
            InstanceId=instance_id,
            DeviceIndex=1,
            EnaQueueCount=_MAX_PER_INTERFACE * 2,
        )
    )
    assert refusal == (
        "InvalidParameterValue",
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed value "
        f"of {_MAX_PER_INTERFACE}",
    ), f"attaching with {_MAX_PER_INTERFACE * 2} queues answered {refusal!r}"
    unattached = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
    assert unattached["Status"] == "available" and "Attachment" not in unattached, (
        f"after the refused attach the interface is {unattached['Status']!r} "
        f"with attachment {unattached.get('Attachment')!r}"
    )

    ec2.attach_network_interface(
        NetworkInterfaceId=eni_id,
        InstanceId=instance_id,
        DeviceIndex=1,
        EnaQueueCount=_MAX_PER_INTERFACE,
    )
    attached = _poll(
        lambda: _instance(ec2, instance_id),
        lambda i: i is not None and _queues_by_device(i).get(1) is not None,
        "second interface attached",
        _budget(ctx, 180.0),
    )
    assert _queues_by_device(attached) == {0: 1, 1: _MAX_PER_INTERFACE}, (
        f"after attaching with {_MAX_PER_INTERFACE} queues the instance reports "
        f"{_queues_by_device(attached)!r}, expected {{0: 1, 1: {_MAX_PER_INTERFACE}}}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
