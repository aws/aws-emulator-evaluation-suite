"""m8id-32xlarge-ena-queue-counts-over-the-published-maxima-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m8id-32xlarge-ena-queue-counts-over-the-published-maxima-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

# large-instance: every launch request here is a DryRun, so no instance of this size starts
INSTANCE_TYPE = "m8id.32xlarge"
DOCUMENTED_PER_INTERFACE = 128
DOCUMENTED_CARD_POOL = 512
AL2023_X86 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
DRY_RUN_OK = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _dry_launch(ctx, ec2, image, subnet, counts, label):
    """(code, message) of a DryRun launch with one interface per queue count in ``counts``.

    A launch that is accepted for real is terminated and reported as a failure.
    """
    interfaces = [
        {"DeviceIndex": i, "SubnetId": subnet, "EnaQueueCount": n} for i, n in enumerate(counts)
    ]
    try:
        resp = ec2.run_instances(
            DryRun=True, ImageId=image, InstanceType=INSTANCE_TYPE, MinCount=1, MaxCount=1,
            NetworkInterfaces=interfaces,
            TagSpecifications=[{"ResourceType": "instance", "Tags": [
                {"Key": "sim2real", "Value": label}, {"Key": "Name", "Value": label}]}],
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ids = [i["InstanceId"] for i in resp.get("Instances", [])]
    if ids:
        ctx.on_cleanup(lambda ids=ids: ec2.terminate_instances(InstanceIds=ids))
    raise AssertionError(f"a DryRun launch with queue counts {counts!r} started instances {ids!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances on m8id.32xlarge accepts 128 ENA queues per interface and 512 per network card,
    the maxima DescribeInstanceTypes publishes, and refuses with InvalidParameterValue one
    interface over the per-interface maximum and one interface more than the card pool allows.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    label = ctx.unique_name("sim2real-ena-m8id-")

    published = ec2.describe_instance_types(InstanceTypes=[INSTANCE_TYPE])["InstanceTypes"]
    assert len(published) == 1, f"DescribeInstanceTypes returned {len(published)} entries"
    net = published[0]["NetworkInfo"]
    cards = net["NetworkCards"]
    assert [c["NetworkCardIndex"] for c in cards] == [0], f"network cards {cards!r}"
    per_interface = cards[0]["MaximumEnaQueueCountPerInterface"]
    pool = cards[0]["MaximumEnaQueueCount"]
    assert (per_interface, pool) == (DOCUMENTED_PER_INTERFACE, DOCUMENTED_CARD_POOL), (
        f"published maxima per interface/card {(per_interface, pool)!r}, documented "
        f"{(DOCUMENTED_PER_INTERFACE, DOCUMENTED_CARD_POOL)!r}"
    )
    fit = pool // per_interface
    assert fit < cards[0]["MaximumNetworkInterfaces"], (
        f"{fit + 1} interfaces exceed the card's interface limit {cards[0]['MaximumNetworkInterfaces']!r}"
    )

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {INSTANCE_TYPE}; offerings {sorted(offered)!r}"
    image = ssm.get_parameter(Name=AL2023_X86)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"the public image parameter held {image!r}"

    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label},
                                                 {"Key": "Name", "Value": label}]}]

    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"VpcId {vpc!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.61.8.0/24", AvailabilityZone=zones[0],
        TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"SubnetId {subnet!r}"

    at_limit = _dry_launch(ctx, ec2, image, subnet, [per_interface], label)
    assert at_limit == DRY_RUN_OK, f"{per_interface} queues on one interface gave {at_limit!r}"
    over = _dry_launch(ctx, ec2, image, subnet, [per_interface * 2], label)
    assert over == ("InvalidParameterValue",
                    "The ENA queue count for an interface on network card 0 exceeds the maximum "
                    f"allowed value of {per_interface}"), (
        f"{per_interface * 2} queues on one interface gave {over!r}"
    )

    full_card = _dry_launch(ctx, ec2, image, subnet, [per_interface] * fit, label)
    assert full_card == DRY_RUN_OK, f"{fit} x {per_interface} queues on card 0 gave {full_card!r}"
    over_card = _dry_launch(ctx, ec2, image, subnet, [per_interface] * (fit + 1), label)
    assert over_card == ("InvalidParameterValue",
                         "The sum of ENA queue counts for all interfaces on network card 0 exceeds "
                         f"the maximum allowed value of {pool}"), (
        f"{fit + 1} x {per_interface} queues on card 0 gave {over_card!r}"
    )

    launched = ec2.describe_instances(Filters=[{"Name": "tag:sim2real", "Values": [label]}])
    found = [i["InstanceId"] for r in launched["Reservations"] for i in r["Instances"]]
    assert found == [], f"DryRun launches left instances {found!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
