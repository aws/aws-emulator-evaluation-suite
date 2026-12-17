"""m8gn-48xlarge-ena-queues-over-128-per-interface-or-384-per-card-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m8gn-48xlarge-ena-queues-over-128-per-interface-or-384-per-card-rejected"
GROUP = "ena-queue-limits"
SERVICES = ["ec2"]

_TYPE = "m8gn.48xlarge"  # large-instance: only ever sent with DryRun, so no instance starts
_PER_INTERFACE = 128
_PER_CARD = 384
_OK = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")


def _refusal_or_dry_run(ec2, request):
    """What a DryRun launch answers as ``(code, message)``; a real launch is terminated and raises."""
    try:
        reply = request()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    made = [i["InstanceId"] for i in reply.get("Instances", [])]
    if made:
        ec2.terminate_instances(InstanceIds=made)
    raise AssertionError(f"the DryRun flag was ignored and {len(made)} instance(s) launched")


def _zone_for(ec2, itype):
    serves = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}],
        )["InstanceTypeOfferings"]
    }
    up = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in serves
    )
    assert up, f"no available zone here offers {itype}; it is offered in {sorted(serves)!r}"
    return up[0]


def _arm64_image(ec2):
    candidates = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-arm64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert candidates, "no available Amazon Linux 2023 arm64 image is published here"
    newest = max(candidates, key=lambda c: c["CreationDate"])
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", newest["ImageId"]), (
        f"the newest image id has the wrong form: {newest['ImageId']!r}"
    )
    return newest["ImageId"]


def _teardown(undo, *not_found):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An m8gn.48xlarge launch takes at most 128 ENA queues per interface and 384 on each of its two
    network cards (768 in all); one queue past either limit, on either card, is refused.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-behav-enam8gn-")
    labels = [{"Key": "sim2real", "Value": marker}, {"Key": "Name", "Value": marker}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.66.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": labels}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"the new VPC id has the wrong form: {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.66.32.0/24",
        AvailabilityZone=_zone_for(ec2, _TYPE),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": labels}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
        f"the new subnet id has the wrong form: {subnet_id!r}"
    )
    image = _arm64_image(ec2)

    def attempt(card0, card1=()):
        """A DryRun launch with ``card0`` queue counts on network card 0 and ``card1`` on card 1."""
        placed = [(0, q) for q in card0] + [(1, q) for q in card1]
        nics = [
            {"DeviceIndex": slot, "NetworkCardIndex": card, "SubnetId": subnet_id, "EnaQueueCount": q}
            for slot, (card, q) in enumerate(placed)
        ]
        return _refusal_or_dry_run(
            ec2,
            lambda: ec2.run_instances(  # large-instance: a DryRun request, no instance starts
                ImageId=image,
                InstanceType=_TYPE,
                MinCount=1,
                MaxCount=1,
                NetworkInterfaces=nics,
                TagSpecifications=[{"ResourceType": "instance", "Tags": labels}],
                DryRun=True,
            ),
        )

    def over(card, cap, what):
        return (
            "InvalidParameterValue",
            f"The {what} on network card {card} exceeds the maximum allowed value of {cap}",
        )

    per_interface = "ENA queue count for an interface"
    per_card = "sum of ENA queue counts for all interfaces"

    got = attempt([_PER_INTERFACE])
    assert got == _OK, f"one interface at {_PER_INTERFACE} queues answered {got!r}"
    got = attempt([_PER_INTERFACE + 1])
    assert got == over(0, _PER_INTERFACE, per_interface), (
        f"one interface at {_PER_INTERFACE + 1} queues answered {got!r}"
    )

    full_card = [_PER_INTERFACE] * (_PER_CARD // _PER_INTERFACE)
    got = attempt(full_card, full_card)
    assert got == _OK, f"both cards filled to {_PER_CARD} queues answered {got!r}"
    got = attempt(full_card + [1])
    assert got == over(0, _PER_CARD, per_card), f"card 0 at {_PER_CARD + 1} queues answered {got!r}"
    got = attempt(full_card, full_card + [1])
    assert got == over(1, _PER_CARD, per_card), (
        f"card 1 at {_PER_CARD + 1} queues beside a full card 0 answered {got!r}"
    )

    left = [
        i["InstanceId"]
        for page in ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
        )
        for r in page["Reservations"]
        for i in r["Instances"]
    ]
    assert left == [], f"{len(left)} instance(s) are in the subnet after DryRun launches only"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
