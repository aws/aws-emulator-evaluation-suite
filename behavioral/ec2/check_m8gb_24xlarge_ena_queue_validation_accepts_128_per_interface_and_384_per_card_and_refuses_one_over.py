"""m8gb-24xlarge-ena-queue-validation-accepts-128-per-interface-and-384-per-card-and-refuses-one-over."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'm8gb-24xlarge-ena-queue-validation-accepts-128-per-interface-and-384-per-card-and-refuses-one-over'
GROUP = 'ena-queues'
SERVICES = ['ec2']

INSTANCE_TYPE = "m8gb.24xlarge"  # large-instance: its documented limit; dry runs only
PER_INTERFACE_MAX = 128
CARD_POOL = 384
DRY_RUN_PASSED = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")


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


def _labels(rtype: str, marker: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": [
        {"Key": "Name", "Value": marker}, {"Key": "sim2real", "Value": marker},
    ]}]


def _dry_run_answer(ctx, ec2, request: dict) -> tuple[str, str]:
    """Code and message a dry-run launch answers with; a launch that really starts is torn down."""
    try:
        result = ec2.run_instances(DryRun=True, **request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ids = [i["InstanceId"] for i in result["Instances"]]
    ctx.on_cleanup(_teardown(lambda ids=ids: ec2.terminate_instances(InstanceIds=ids),
                             "InvalidInstanceID.NotFound"))
    raise AssertionError(f"a dry-run launch returned {len(ids)} running instance(s)")


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Dry-run launch validation on m8gb.24xlarge answers DryRunOperation for 128 ENA queues per
    interface and 384 on the card and refuses 129 on one interface and 385 across four; the
    maximum it enforces is the one DescribeInstanceTypes publishes. No instance is launched.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-gbq-")

    card = ec2.describe_instance_types(
        InstanceTypes=[INSTANCE_TYPE]
    )["InstanceTypes"][0]["NetworkInfo"]["NetworkCards"][0]
    published = (card.get("MaximumEnaQueueCountPerInterface"), card.get("MaximumEnaQueueCount"))
    assert published == (PER_INTERFACE_MAX, CARD_POOL), (
        f"{INSTANCE_TYPE} card 0 publishes per-interface/pool maxima {published!r}"
    )

    zones = sorted(o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}],
    )["InstanceTypeOfferings"])
    assert zones, f"{INSTANCE_TYPE} is offered in no zone of {ctx.region}"

    arm_images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-arm64"]},
        {"Name": "state", "Values": ["available"]},
    ])["Images"]
    assert arm_images, "no available Amazon Linux 2023 arm64 image was listed"
    image_id = _shaped(max(arm_images, key=lambda i: i["CreationDate"])["ImageId"], "ami")

    vpc_id = _shaped(ec2.create_vpc(
        CidrBlock="10.96.0.0/16", TagSpecifications=_labels("vpc", marker)
    )["Vpc"]["VpcId"], "vpc")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = _shaped(ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.96.40.0/24", AvailabilityZone=zones[0],
        TagSpecifications=_labels("subnet", marker),
    )["Subnet"]["SubnetId"], "subnet")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))

    def request(counts: list[int]) -> dict:
        return {
            "ImageId": image_id, "InstanceType": INSTANCE_TYPE, "MinCount": 1, "MaxCount": 1,
            "NetworkInterfaces": [
                {"DeviceIndex": i, "SubnetId": subnet_id, "EnaQueueCount": n}
                for i, n in enumerate(counts)
            ],
            "TagSpecifications": _labels("instance", marker),
        }

    per_interface = ("InvalidParameterValue",
                     "The ENA queue count for an interface on network card 0 exceeds the "
                     f"maximum allowed value of {PER_INTERFACE_MAX}")
    card_sum = ("InvalidParameterValue",
                "The sum of ENA queue counts for all interfaces on network card 0 exceeds the "
                f"maximum allowed value of {CARD_POOL}")

    cases = [
        ("128 on one interface", [PER_INTERFACE_MAX], DRY_RUN_PASSED),
        ("129 on one interface", [PER_INTERFACE_MAX + 1], per_interface),
        ("256 on one interface", [PER_INTERFACE_MAX * 2], per_interface),
        ("128 on each of three interfaces", [PER_INTERFACE_MAX] * 3, DRY_RUN_PASSED),
        ("385 across four interfaces", [PER_INTERFACE_MAX] * 3 + [1], card_sum),
    ]
    for label, counts, expected in cases:
        got = _dry_run_answer(ctx, ec2, request(counts))
        assert got == expected, f"{label}: expected {expected!r}, got {got!r}"

    launched = ec2.describe_instances(
        Filters=[{"Name": "tag:sim2real", "Values": [marker]}]
    )["Reservations"]
    assert launched == [], f"dry-run launches left {len(launched)} reservation(s) behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
