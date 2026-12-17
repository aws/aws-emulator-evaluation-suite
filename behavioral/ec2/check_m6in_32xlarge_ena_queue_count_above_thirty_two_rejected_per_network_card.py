"""m6in-32xlarge-ena-queue-count-above-thirty-two-rejected-per-network-card."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m6in-32xlarge-ena-queue-count-above-thirty-two-rejected-per-network-card"
GROUP = "ena-queues"
SERVICES = ["ec2"]

# large-instance: the limit under test belongs to this type; only DryRun requests name it, so nothing launches
KIND = "m6in.32xlarge"
CEILING = 32
DRY_RUN_OK = "Request would have succeeded, but DryRun flag is set."


def _cleanup_ignoring(code_when_gone: str, delete):
    def go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code_when_gone:
                raise
    return go


def _answer(fn) -> tuple:
    """(Error.Code, Error.Message) that ``fn`` raised; a plain success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected an error answer, got a success: {got!r}")


def _x86_al2023(ec2) -> str:
    imgs = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
        {"Name": "state", "Values": ["available"]},
    ])["Images"]
    assert imgs, "no Amazon Linux 2023 x86_64 image is available"
    return sorted(imgs, key=lambda i: i["CreationDate"])[-1]["ImageId"]


def _az(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [KIND]}])["InstanceTypeOfferings"]}
    live = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert live, f"no available zone offers {KIND}; offered in {sorted(offered)!r}"
    return live[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DryRun RunInstances of m6in.32xlarge caps each network card's interface at 32 ENA
    queues: 32 on both passes validation, and 64 on either card is refused naming that card.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    tag_value = ctx.unique_name("sim2real-ena32x-")
    tagged = lambda kind: [{"ResourceType": kind,
                            "Tags": [{"Key": "sim2real", "Value": tag_value}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.74.0.0/16", TagSpecifications=tagged("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_cleanup_ignoring("InvalidVpcID.NotFound", lambda: ec2.delete_vpc(VpcId=vpc_id)))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.74.4.0/24", AvailabilityZone=_az(ec2),
                                  TagSpecifications=tagged("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_cleanup_ignoring("InvalidSubnetID.NotFound",
                                     lambda: ec2.delete_subnet(SubnetId=subnet_id)))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet_id), f"CreateSubnet returned SubnetId {subnet_id!r}"
    ami = _x86_al2023(ec2)

    def attempt(card0: int, card1: int) -> tuple:
        interfaces = [
            {"DeviceIndex": 0, "NetworkCardIndex": 0, "SubnetId": subnet_id, "EnaQueueCount": card0},
            {"DeviceIndex": 1, "NetworkCardIndex": 1, "SubnetId": subnet_id, "EnaQueueCount": card1},
        ]
        return _answer(lambda: ec2.run_instances(
            DryRun=True, ImageId=ami, InstanceType=KIND, MinCount=1, MaxCount=1,
            NetworkInterfaces=interfaces, TagSpecifications=tagged("instance")))

    def over_limit(card: int) -> str:
        return (f"The ENA queue count for an interface on network card {card} exceeds the "
                f"maximum allowed value of {CEILING}")

    both_at_ceiling = attempt(CEILING, CEILING)
    assert both_at_ceiling == ("DryRunOperation", DRY_RUN_OK), (
        f"{CEILING} queues on each card answered {both_at_ceiling!r}"
    )

    second_over = attempt(CEILING, CEILING * 2)
    assert second_over[0] == "InvalidParameterValue", f"64 on card 1 answered {second_over!r}"
    assert second_over[1] == over_limit(1), (
        f"64 on card 1 read {second_over[1]!r}, expected {over_limit(1)!r}"
    )

    first_over = attempt(CEILING * 2, CEILING)
    assert first_over[0] == "InvalidParameterValue", f"64 on card 0 answered {first_over!r}"
    assert first_over[1] == over_limit(0), (
        f"64 on card 0 read {first_over[1]!r}, expected {over_limit(0)!r}"
    )

    launched = [i["InstanceId"] for page in ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:sim2real", "Values": [tag_value]}])
        for res in page["Reservations"] for i in res["Instances"]]
    assert launched == [], f"instances tagged by this check exist: {launched!r}"

    again = attempt(CEILING, CEILING)
    assert again == ("DryRunOperation", DRY_RUN_OK), f"{CEILING} on each card then answered {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
