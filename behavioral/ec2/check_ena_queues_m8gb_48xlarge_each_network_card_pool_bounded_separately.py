"""ena-queues-m8gb-48xlarge-each-network-card-pool-bounded-separately."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queues-m8gb-48xlarge-each-network-card-pool-bounded-separately"
GROUP = "ena-queues"
SERVICES = ["ec2"]

# large-instance: the per-card pools asserted exist only on a two-card type; every launch is a DryRun
TYPE_NAME = "m8gb.48xlarge"
IMAGE_REF = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
QUEUES_PER_INTERFACE = 128
QUEUES_PER_CARD = 384
ACCEPTED = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")


def _guarded(delete, gone: str):
    """Run ``delete``; only the ``gone`` error code counts as already deleted."""

    def call() -> None:
        try:
            delete()
        except ClientError as e:
            if e.response["Error"]["Code"] != gone:
                raise

    return call


def _try_launch(ec2, subnet: str, marker: str, layout: list[tuple[int, int]]) -> tuple[str, str]:
    """Code and message of a DryRun launch; ``layout`` lists (network card, queue count)."""
    nics = [{"DeviceIndex": pos, "NetworkCardIndex": card, "SubnetId": subnet,
             "EnaQueueCount": queues} for pos, (card, queues) in enumerate(layout)]
    try:
        out = ec2.run_instances(
            DryRun=True, ImageId=IMAGE_REF, InstanceType=TYPE_NAME, MinCount=1, MaxCount=1,
            NetworkInterfaces=nics,
            TagSpecifications=[{"ResourceType": "instance",
                                "Tags": [{"Key": "sim2real", "Value": marker}]}],
        )
    except ClientError as e:
        return e.response["Error"]["Code"], e.response["Error"]["Message"]
    raise AssertionError(f"the DryRun launch was not refused at all: {out!r}")


def _over(kind: str, card: int, limit: int) -> tuple[str, str]:
    return ("InvalidParameterValue", f"The {kind} on network card {card} exceeds the maximum "
            f"allowed value of {limit}")


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """m8gb.48xlarge gives each of its two network cards its own 384-queue pool: 768 queues across
    both cards are accepted, and one queue past either card's pool is refused for that card.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-behav-enacard-")

    offer_zones = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [TYPE_NAME]}])["InstanceTypeOfferings"]}
    available = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    zone = sorted(set(available) & offer_zones)
    assert zone, f"no available zone of {sorted(available)!r} offers {TYPE_NAME}"

    tag_list = [{"Key": "sim2real", "Value": marker}]
    vpc = ec2.create_vpc(CidrBlock="10.168.0.0/22", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag_list}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_guarded(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.168.2.0/24", AvailabilityZone=zone[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": tag_list}],
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_guarded(lambda s=subnet: ec2.delete_subnet(SubnetId=s),
                            "InvalidSubnetID.NotFound"))

    per_card = QUEUES_PER_CARD // QUEUES_PER_INTERFACE
    both_full = [(0, QUEUES_PER_INTERFACE)] * per_card + [(1, QUEUES_PER_INTERFACE)] * per_card
    seen = _try_launch(ec2, subnet, marker, both_full)
    assert seen == ACCEPTED, f"{2 * QUEUES_PER_CARD} queues split over two cards got {seen!r}"

    seen = _try_launch(ec2, subnet, marker, both_full + [(1, 1)])
    assert seen == _over("sum of ENA queue counts for all interfaces", 1, QUEUES_PER_CARD), (
        f"one queue past card 1's pool got {seen!r}"
    )

    seen = _try_launch(ec2, subnet, marker, [(0, QUEUES_PER_INTERFACE)] * per_card + [(0, 1)])
    assert seen == _over("sum of ENA queue counts for all interfaces", 0, QUEUES_PER_CARD), (
        f"one queue past card 0's pool got {seen!r}"
    )

    seen = _try_launch(ec2, subnet, marker, [(0, QUEUES_PER_INTERFACE),
                                             (1, QUEUES_PER_INTERFACE * 2)])
    assert seen == _over("ENA queue count for an interface", 1, QUEUES_PER_INTERFACE), (
        f"an interface on card 1 at {QUEUES_PER_INTERFACE * 2} queues got {seen!r}"
    )

    tagged = [i["InstanceId"] for page in ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:sim2real", "Values": [marker]}])
        for r in page["Reservations"] for i in r["Instances"]]
    assert tagged == [], f"{len(tagged)} instance(s) exist under the refused launches' tag"

    seen = _try_launch(ec2, subnet, marker, both_full)
    assert seen == ACCEPTED, f"the accepted two-card launch sent again got {seen!r}"

    info = ec2.describe_instance_types(InstanceTypes=[TYPE_NAME])["InstanceTypes"][0]
    cards = sorted((c["NetworkCardIndex"], c.get("MaximumEnaQueueCountPerInterface"),
                    c.get("MaximumEnaQueueCount")) for c in info["NetworkInfo"]["NetworkCards"])
    assert cards == [(0, QUEUES_PER_INTERFACE, QUEUES_PER_CARD),
                     (1, QUEUES_PER_INTERFACE, QUEUES_PER_CARD)], (
        f"{TYPE_NAME} publishes per-card bounds {cards!r}, not the ones enforced"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
