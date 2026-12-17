"""m6idn-12xlarge-ena-queue-count-above-thirty-two-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m6idn-12xlarge-ena-queue-count-above-thirty-two-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

# large-instance: the limit under test belongs to this type; only DryRun requests name it, so nothing launches
INSTANCE_TYPE = "m6idn.12xlarge"
PER_INTERFACE_LIMIT = 32
NEXT_POWER_OF_TWO = 64


def _undo_unless_gone(fn, gone_code: str):
    def cleanup() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise
    return cleanup


def _error_of(call) -> tuple:
    """Code and message of the refusal ``call`` raises; raises itself when ``call`` succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _amazon_linux_image(ec2) -> str:
    found = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert found, "DescribeImages listed no available Amazon Linux 2023 x86_64 image"
    found.sort(key=lambda img: img["CreationDate"])
    return found[-1]["ImageId"]


def _zone_offering(ec2, instance_type: str) -> str:
    up = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]}
    offers = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}],
    )["InstanceTypeOfferings"]
    zones = sorted(o["Location"] for o in offers if o["Location"] in up)
    assert zones, f"{instance_type} is offered in no available zone: {offers!r}"
    return zones[0]


def _dry_run_outcome(ec2, image_id: str, subnet_id: str, queues: int, marker: str) -> tuple:
    """RunInstances with DryRun set: ('DryRunOperation', msg) means every parameter was accepted."""
    return _error_of(lambda: ec2.run_instances(
        DryRun=True, ImageId=image_id, InstanceType=INSTANCE_TYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id, "EnaQueueCount": queues}],
        TagSpecifications=[{"ResourceType": "instance",
                            "Tags": [{"Key": "sim2real", "Value": marker}]}],
    ))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DryRun RunInstances of m6idn.12xlarge passes validation with 32 ENA queues on an
    interface, its published per-interface maximum, and refuses 64 with InvalidParameterValue.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-ena12x-")
    label = [{"Key": "sim2real", "Value": marker}]

    vpc_id = ec2.create_vpc(CidrBlock="10.73.0.0/16",
                            TagSpecifications=[{"ResourceType": "vpc", "Tags": label}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo_unless_gone(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                     "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.73.8.0/24",
        AvailabilityZone=_zone_offering(ec2, INSTANCE_TYPE),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo_unless_gone(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                     "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet_id), f"CreateSubnet returned SubnetId {subnet_id!r}"
    image_id = _amazon_linux_image(ec2)

    cards = ec2.describe_instance_types(
        InstanceTypes=[INSTANCE_TYPE])["InstanceTypes"][0]["NetworkInfo"]["NetworkCards"]
    published = [c.get("MaximumEnaQueueCountPerInterface") for c in cards]
    assert published == [PER_INTERFACE_LIMIT], (
        f"{INSTANCE_TYPE} publishes per-interface maxima {published!r}, expected one card of "
        f"{PER_INTERFACE_LIMIT}"
    )

    accepted = "Request would have succeeded, but DryRun flag is set."
    code, msg = _dry_run_outcome(ec2, image_id, subnet_id, PER_INTERFACE_LIMIT, marker)
    assert (code, msg) == ("DryRunOperation", accepted), (
        f"{PER_INTERFACE_LIMIT} queues answered {code!r}: {msg!r}"
    )

    code, msg = _dry_run_outcome(ec2, image_id, subnet_id, NEXT_POWER_OF_TWO, marker)
    assert code == "InvalidParameterValue", f"{NEXT_POWER_OF_TWO} queues answered {code!r}: {msg!r}"
    want = ("The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
            f"value of {PER_INTERFACE_LIMIT}")
    assert msg == want, f"refusal read {msg!r}, expected {want!r}"

    listed = [i["InstanceId"] for page in ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:sim2real", "Values": [marker]}])
        for r in page["Reservations"] for i in r["Instances"]]
    assert listed == [], f"instances carrying this check's tag exist: {listed!r}"

    code, msg = _dry_run_outcome(ec2, image_id, subnet_id, PER_INTERFACE_LIMIT, marker)
    assert (code, msg) == ("DryRunOperation", accepted), (
        f"after the refusal, {PER_INTERFACE_LIMIT} queues answered {code!r}: {msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
