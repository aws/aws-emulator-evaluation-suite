"""m8id-4xlarge-ena-queues-at-the-interface-and-card-maximum-launch-while-one-over-is-refused."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'm8id-4xlarge-ena-queues-at-the-interface-and-card-maximum-launch-while-one-over-is-refused'
GROUP = 'ena-queues'
SERVICES = ['ec2']

INSTANCE_TYPE = "m8id.4xlarge"
PER_INTERFACE_MAX = 16
CARD_POOL = 64


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped(value, prefix: str) -> str:
    """Return ``value`` once it has its documented form: ``prefix``-, then 8 to 17 hex digits."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value), (
        f"expected a {prefix}- id of 8 to 17 hex digits, got a {type(value).__name__} "
        f"of length {len(value) if isinstance(value, str) else 0}"
    )
    return value


def _tagged(rtype: str, marker: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": [
        {"Key": "Name", "Value": marker}, {"Key": "sim2real", "Value": marker},
    ]}]


def _terminate_and_wait(ec2, instance_ids: list[str]) -> None:
    ec2.terminate_instances(InstanceIds=instance_ids)
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=instance_ids, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _delete_subnet_when_empty(ec2, subnet_id: str) -> None:
    """Interfaces deleted on termination can linger briefly; wait for them before the subnet."""
    deadline, pause = time.monotonic() + 240, 1.0
    while ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
    )["NetworkInterfaces"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"network interfaces still in subnet {subnet_id} after 240s")
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    ec2.delete_subnet(SubnetId=subnet_id)


def _launch_refusal(ctx, ec2, **kwargs) -> tuple[str, str]:
    """Code and message of a launch expected to be refused; a wrongly accepted launch is torn down."""
    try:
        result = ec2.run_instances(**kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ids = [i["InstanceId"] for i in result["Instances"]]
    ctx.on_cleanup(_teardown(lambda ids=ids: _terminate_and_wait(ec2, ids),
                             "InvalidInstanceID.NotFound"))
    raise AssertionError(f"expected the launch to be refused, but it started {len(ids)} instance(s)")


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On m8id.4xlarge an interface takes at most 16 ENA queues and the card's pool is 64: four
    interfaces of 16 launch and read back 16 each, while 17 on one or 65 in all is refused.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-enaq-")

    offerings = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}],
    )["InstanceTypeOfferings"]
    zones = sorted(o["Location"] for o in offerings)
    assert zones, f"{INSTANCE_TYPE} is offered in no zone of {ctx.region}"

    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
        {"Name": "state", "Values": ["available"]},
    ])["Images"]
    assert images, "no available Amazon Linux 2023 x86_64 image was listed"
    image_id = _shaped(max(images, key=lambda i: i["CreationDate"])["ImageId"], "ami")

    vpc_id = _shaped(ec2.create_vpc(
        CidrBlock="10.64.0.0/16", TagSpecifications=_tagged("vpc", marker)
    )["Vpc"]["VpcId"], "vpc")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = _shaped(ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.64.8.0/24", AvailabilityZone=zones[0],
        TagSpecifications=_tagged("subnet", marker),
    )["Subnet"]["SubnetId"], "subnet")
    ctx.on_cleanup(_teardown(lambda: _delete_subnet_when_empty(ec2, subnet_id),
                             "InvalidSubnetID.NotFound"))

    def launch(counts: list[int]) -> dict:
        return {
            "ImageId": image_id, "InstanceType": INSTANCE_TYPE, "MinCount": 1, "MaxCount": 1,
            "NetworkInterfaces": [
                {"DeviceIndex": i, "SubnetId": subnet_id, "EnaQueueCount": n,
                 "DeleteOnTermination": True}
                for i, n in enumerate(counts)
            ],
            "TagSpecifications": _tagged("instance", marker),
        }

    code, msg = _launch_refusal(ctx, ec2, **launch([PER_INTERFACE_MAX + 1]))
    assert (code, msg) == (
        "InvalidParameterValue",
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {PER_INTERFACE_MAX}",
    ), f"{PER_INTERFACE_MAX + 1} queues on one interface gave {code!r}: {msg!r}"

    code, msg = _launch_refusal(ctx, ec2, **launch([PER_INTERFACE_MAX] * 4 + [1]))
    assert (code, msg) == (
        "InvalidParameterValue",
        "The sum of ENA queue counts for all interfaces on network card 0 exceeds the maximum "
        f"allowed value of {CARD_POOL}",
    ), f"{CARD_POOL + 1} queues across five interfaces gave {code!r}: {msg!r}"

    refused = ec2.describe_instances(
        Filters=[{"Name": "tag:sim2real", "Values": [marker]}]
    )["Reservations"]
    assert refused == [], f"refused launches left {len(refused)} reservation(s) behind"

    started = ec2.run_instances(**launch([PER_INTERFACE_MAX] * 4))
    instance_id = _shaped(started["Instances"][0]["InstanceId"], "i")
    ctx.on_cleanup(_teardown(lambda: _terminate_and_wait(ec2, [instance_id]),
                             "InvalidInstanceID.NotFound"))
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )

    interfaces = ec2.describe_network_interfaces(
        Filters=[{"Name": "attachment.instance-id", "Values": [instance_id]}]
    )["NetworkInterfaces"]
    by_device = {n["Attachment"]["DeviceIndex"]: n["Attachment"].get("EnaQueueCount")
                 for n in interfaces}
    assert by_device == {i: PER_INTERFACE_MAX for i in range(4)}, (
        f"attached interfaces report queue counts {by_device!r}, expected 16 on devices 0-3"
    )
    assert sum(by_device.values()) == CARD_POOL, (
        f"the interfaces hold {sum(by_device.values())!r} queues, expected the pool of {CARD_POOL}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
