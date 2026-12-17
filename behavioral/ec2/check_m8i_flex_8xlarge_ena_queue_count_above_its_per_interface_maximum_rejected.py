"""m8i-flex-8xlarge-ena-queue-count-above-its-per-interface-maximum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m8i-flex-8xlarge-ena-queue-count-above-its-per-interface-maximum-rejected"
GROUP = "limits"
SERVICES = ["ec2"]

# large-instance: only dry-run launches are sent; no instance of this type is started
_TYPE = "m8i-flex.8xlarge"
_DOC_MAX_PER_INTERFACE = 16
_DOC_DEFAULT_PER_INTERFACE = 4
_DOC_CARD_POOL = 64
_CIDR = "10.62.0.0/24"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _gone_ok(undo, *missing: str):
    """Cleanup that treats only the resource's own not-found codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) AWS refuses ``fn`` with; a call that goes through raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _labels(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _card_zero(ec2) -> dict:
    """Card 0 of the type's published network information."""
    types = ec2.describe_instance_types(InstanceTypes=[_TYPE])["InstanceTypes"]
    assert [t["InstanceType"] for t in types] == [_TYPE], (
        f"DescribeInstanceTypes for {_TYPE} answered {[t['InstanceType'] for t in types]!r}")
    cards = {c["NetworkCardIndex"]: c for c in types[0]["NetworkInfo"]["NetworkCards"]}
    assert 0 in cards, f"{_TYPE} lists network cards {sorted(cards)!r}, expected card 0"
    return cards[0]


def _zone_offering(ec2) -> str:
    offered = set()
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}]):
        offered |= {o["Location"] for o in page["InstanceTypeOfferings"]}
    up = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert up, f"no available zone offers {_TYPE}; offered in {sorted(offered)!r}"
    return up[0]


def _dry_launch(ec2, image: str, subnet: str, name: str, queues: int):
    return lambda: ec2.run_instances(
        DryRun=True, ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "EnaQueueCount": queues}],
        TagSpecifications=_labels("instance", name))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Request validation only: an m8i-flex.8xlarge dry-run launch asking 16 ENA queues on an
    interface, its published maximum, answers DryRunOperation, while 32 is refused with
    InvalidParameterValue.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html"""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-enaq-")

    card = _card_zero(ec2)
    published = (card.get("DefaultEnaQueueCountPerInterface"),
                 card.get("MaximumEnaQueueCountPerInterface"), card.get("MaximumEnaQueueCount"))
    assert published == (_DOC_DEFAULT_PER_INTERFACE, _DOC_MAX_PER_INTERFACE, _DOC_CARD_POOL), (
        f"{_TYPE} card 0 publishes (default, per-interface max, pool) {published!r}")
    limit = card["MaximumEnaQueueCountPerInterface"]

    zone = _zone_offering(ec2)
    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=_labels("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=_CIDR, AvailabilityZone=zone,
                               TagSpecifications=_labels("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_subnet(SubnetId=subnet),
                            "InvalidSubnetID.NotFound"))
    image = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]

    at_limit = _refusal(_dry_launch(ec2, image, subnet, name, limit))
    assert at_limit == ("DryRunOperation", "Request would have succeeded, but DryRun flag is set."), (
        f"a dry-run launch with EnaQueueCount={limit} answered {at_limit!r}")

    over = limit * 2
    refused = _refusal(_dry_launch(ec2, image, subnet, name, over))
    assert refused == ("InvalidParameterValue", (
        f"The ENA queue count for an interface on network card 0 exceeds the maximum allowed value of {limit}")), (
        f"a dry-run launch with EnaQueueCount={over} answered {refused!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
