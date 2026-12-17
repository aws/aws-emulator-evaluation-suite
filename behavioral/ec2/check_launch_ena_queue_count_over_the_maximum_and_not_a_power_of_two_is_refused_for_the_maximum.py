"""launch-ena-queue-count-over-the-maximum-and-not-a-power-of-two-is-refused-for-the-maximum."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'launch-ena-queue-count-over-the-maximum-and-not-a-power-of-two-is-refused-for-the-maximum'
GROUP = 'ena-queues'
SERVICES = ['ec2']

INSTANCE_TYPE = "m8i.4xlarge"
PER_INTERFACE_MAX = 16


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


def _tag_set(rtype: str, marker: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": [
        {"Key": "Name", "Value": marker}, {"Key": "sim2real", "Value": marker},
    ]}]


@tags("axis:precedence", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A launch's ENA queue count must be a power of two and at most the type's maximum; 17 on
    m8i.4xlarge breaks both and is refused for the maximum, not for the power of two.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-pow2q-")

    zones = sorted(o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}],
    )["InstanceTypeOfferings"])
    assert zones, f"{INSTANCE_TYPE} is offered in no zone of {ctx.region}"
    candidates = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
        {"Name": "state", "Values": ["available"]},
    ])["Images"]
    assert candidates, "no available Amazon Linux 2023 x86_64 image was listed"
    image_id = _shaped(max(candidates, key=lambda i: i["CreationDate"])["ImageId"], "ami")

    vpc_id = _shaped(ec2.create_vpc(
        CidrBlock="10.128.0.0/16", TagSpecifications=_tag_set("vpc", marker)
    )["Vpc"]["VpcId"], "vpc")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = _shaped(ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.128.16.0/24", AvailabilityZone=zones[0],
        TagSpecifications=_tag_set("subnet", marker),
    )["Subnet"]["SubnetId"], "subnet")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))

    def answer(queues: int) -> tuple[str, str]:
        try:
            result = ec2.run_instances(
                DryRun=True, ImageId=image_id, InstanceType=INSTANCE_TYPE, MinCount=1,
                MaxCount=1, TagSpecifications=_tag_set("instance", marker),
                NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id,
                                    "EnaQueueCount": queues}],
            )
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        ids = [i["InstanceId"] for i in result["Instances"]]
        ctx.on_cleanup(_teardown(lambda ids=ids: ec2.terminate_instances(InstanceIds=ids),
                                 "InvalidInstanceID.NotFound"))
        raise AssertionError(f"a dry-run launch with {queues} queues started {len(ids)} instance(s)")

    passed = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")
    not_power = ("InvalidParameterValue", "The ENA queue count specified must be a power of 2")
    over_max = ("InvalidParameterValue",
                "The ENA queue count for an interface on network card 0 exceeds the maximum "
                f"allowed value of {PER_INTERFACE_MAX}")

    for queues, expected in (
        (PER_INTERFACE_MAX, passed),
        (12, not_power),
        (PER_INTERFACE_MAX * 2, over_max),
        (PER_INTERFACE_MAX + 1, over_max),
        (8, passed),
    ):
        got = answer(queues)
        assert got == expected, f"{queues} queues: expected {expected!r}, got {got!r}"

    leftover = ec2.describe_instances(
        Filters=[{"Name": "tag:sim2real", "Values": [marker]}]
    )["Reservations"]
    assert leftover == [], f"dry-run launches left {len(leftover)} reservation(s) behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
