"""ena-queue-count-m8gb-16xlarge-per-interface-and-card-pool-limits-refused-one-above-maximum."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-count-m8gb-16xlarge-per-interface-and-card-pool-limits-refused-one-above-maximum"
GROUP = "network-interfaces"
SERVICES = ["ec2"]

INSTANCE_TYPE = "m8gb.16xlarge"  # large-instance: only dry-run launches, nothing is started
DEFAULT_PER_INTERFACE = 16
PER_INTERFACE_MAX = 64
CARD_POOL = 256
DRY_RUN_OK = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any error but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _dry_run(ec2, image_id: str, subnet_id: str, counts: list[int]) -> tuple[str, str]:
    """(code, message) of a dry-run launch with one interface per entry of ``counts``."""
    interfaces = [
        {"DeviceIndex": i, "SubnetId": subnet_id, "EnaQueueCount": n} for i, n in enumerate(counts)
    ]
    try:
        out = ec2.run_instances(
            DryRun=True, ImageId=image_id, InstanceType=INSTANCE_TYPE, MinCount=1, MaxCount=1,
            NetworkInterfaces=interfaces,
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a dry-run launch returned a response instead of an error: {out!r}")


def _latest_al2023(ec2, arch: str) -> str:
    """The newest Amazon Linux 2023 image id for ``arch``, owned by Amazon."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": [f"al2023-ami-2023.*-kernel-6.1-{arch}"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, f"no available Amazon Linux 2023 image for {arch!r} in this region"
    return max(images, key=lambda im: im["CreationDate"])["ImageId"]


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On m8gb.16xlarge a dry-run launch takes 64 ENA queues per interface and 256 across the card,
    and refuses 65 on one interface and 257 across the card, each with its own limit.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")

    info = ec2.describe_instance_types(InstanceTypes=[INSTANCE_TYPE])["InstanceTypes"][0]
    card = info["NetworkInfo"]["NetworkCards"][0]
    published = (
        info["NetworkInfo"].get("FlexibleEnaQueuesSupport"),
        card.get("DefaultEnaQueueCountPerInterface"),
        card.get("MaximumEnaQueueCountPerInterface"),
        card.get("MaximumEnaQueueCount"),
    )
    expected = ("supported", DEFAULT_PER_INTERFACE, PER_INTERFACE_MAX, CARD_POOL)
    assert published == expected, (
        f"{INSTANCE_TYPE} publishes (flexible, default, per-interface max, card pool) "
        f"{published!r}, expected {expected!r}"
    )
    arch = info["ProcessorInfo"]["SupportedArchitectures"][0]

    offers = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}],
    )["InstanceTypeOfferings"]
    zones = sorted(o["Location"] for o in offers)
    assert zones, f"{INSTANCE_TYPE} is offered in no availability zone of {ctx.region}"

    name = ctx.unique_name("sim2real-behav-enaq-")
    labels = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.72.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": labels}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.72.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": labels}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )
    image_id = _latest_al2023(ec2, arch)

    per_interface_refusal = (
        "InvalidParameterValue",
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {PER_INTERFACE_MAX}",
    )
    at_max = _dry_run(ec2, image_id, subnet_id, [PER_INTERFACE_MAX])
    assert at_max == DRY_RUN_OK, f"{PER_INTERFACE_MAX} queues on one interface gave {at_max!r}"
    one_over = _dry_run(ec2, image_id, subnet_id, [PER_INTERFACE_MAX + 1])
    assert one_over == per_interface_refusal, (
        f"{PER_INTERFACE_MAX + 1} queues on one interface gave {one_over!r}"
    )

    full_pool = [PER_INTERFACE_MAX] * (CARD_POOL // PER_INTERFACE_MAX)
    at_pool = _dry_run(ec2, image_id, subnet_id, full_pool)
    assert at_pool == DRY_RUN_OK, f"queue counts {full_pool} summing to the pool gave {at_pool!r}"
    over_pool = full_pool + [1]
    pool_refusal = (
        "InvalidParameterValue",
        "The sum of ENA queue counts for all interfaces on network card 0 exceeds the maximum "
        f"allowed value of {CARD_POOL}",
    )
    past_pool = _dry_run(ec2, image_id, subnet_id, over_pool)
    assert past_pool == pool_refusal, (
        f"queue counts {over_pool} summing to one over the pool gave {past_pool!r}"
    )

    launched = ec2.describe_instances(Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])
    assert launched["Reservations"] == [], (
        f"dry-run launches left {len(launched['Reservations'])} reservation(s) in the subnet"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
