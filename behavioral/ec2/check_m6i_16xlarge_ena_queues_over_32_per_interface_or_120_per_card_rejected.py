"""m6i-16xlarge-ena-queues-over-32-per-interface-or-120-per-card-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m6i-16xlarge-ena-queues-over-32-per-interface-or-120-per-card-rejected"
GROUP = "ena-queue-limits"
SERVICES = ["ec2"]

_TYPE = "m6i.16xlarge"  # large-instance: only ever sent with DryRun, so no instance starts
_PER_INTERFACE = 32
_CARD_POOL = 120
_ACCEPTED = "Request would have succeeded, but DryRun flag is set."


def _answer(ec2, fn):
    """``(code, message)`` of a dry-run launch; a launch that really happens is undone, then raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ids = [i["InstanceId"] for i in result.get("Instances", [])]
    if ids:
        ec2.terminate_instances(InstanceIds=ids)
    raise AssertionError(f"a DryRun launch returned {len(ids)} instance(s) instead of an error")


def _usable_zone(ec2, itype):
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {itype}; offered in {sorted(offered)!r}"
    return zones[0]


def _latest_al2023(ec2, arch):
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": [f"al2023-ami-2023.*-kernel-6.1-{arch}"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, f"no available Amazon Linux 2023 {arch} image is published"
    image_id = max(images, key=lambda i: i["CreationDate"])["ImageId"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"DescribeImages returned ImageId {image_id!r}"
    return image_id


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
    """An m6i.16xlarge launch takes at most 32 ENA queues per interface and 120 on its network card:
    32 and a 120 total are accepted, 33 on one interface and a 121 total are refused.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-enam6i-")
    tagset = [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.64.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tagset}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.64.8.0/24",
        AvailabilityZone=_usable_zone(ec2, _TYPE),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tagset}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
        f"CreateSubnet returned SubnetId {subnet_id!r}"
    )
    image_id = _latest_al2023(ec2, "x86_64")

    def launch(*queue_counts):
        interfaces = [
            {"DeviceIndex": index, "SubnetId": subnet_id, "EnaQueueCount": count}
            for index, count in enumerate(queue_counts)
        ]
        return _answer(
            ec2,
            lambda: ec2.run_instances(  # large-instance: a DryRun launch that never starts
                ImageId=image_id,
                InstanceType=_TYPE,
                MinCount=1,
                MaxCount=1,
                NetworkInterfaces=interfaces,
                TagSpecifications=[{"ResourceType": "instance", "Tags": tagset}],
                DryRun=True,
            ),
        )

    at_limit = launch(_PER_INTERFACE)
    assert at_limit == ("DryRunOperation", _ACCEPTED), (
        f"{_PER_INTERFACE} queues on one interface answered {at_limit!r}"
    )
    over = launch(_PER_INTERFACE + 1)
    assert over == (
        "InvalidParameterValue",
        f"The ENA queue count for an interface on network card 0 exceeds the maximum allowed value "
        f"of {_PER_INTERFACE}",
    ), f"{_PER_INTERFACE + 1} queues on one interface answered {over!r}"

    # Powers of two that fill the 120-queue pool exactly; one more queue overfills it.
    full_pool = (32, 32, 32, 16, 8)
    pool_at_limit = launch(*full_pool)
    assert pool_at_limit == ("DryRunOperation", _ACCEPTED), (
        f"interfaces totalling {_CARD_POOL} queues answered {pool_at_limit!r}"
    )
    pool_over = launch(*full_pool, 1)
    assert pool_over == (
        "InvalidParameterValue",
        f"The sum of ENA queue counts for all interfaces on network card 0 exceeds the maximum "
        f"allowed value of {_CARD_POOL}",
    ), f"interfaces totalling {_CARD_POOL + 1} queues answered {pool_over!r}"

    launched = [
        i["InstanceId"]
        for page in ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
        )
        for r in page["Reservations"]
        for i in r["Instances"]
    ]
    assert launched == [], f"{len(launched)} instance(s) exist in the subnet after dry-run launches"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
