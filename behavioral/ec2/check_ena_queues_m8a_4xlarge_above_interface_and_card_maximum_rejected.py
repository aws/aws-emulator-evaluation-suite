"""ena-queues-m8a-4xlarge-above-interface-and-card-maximum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queues-m8a-4xlarge-above-interface-and-card-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8a.4xlarge"
_AMI = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_PER_INTERFACE_MAX = 16
_CARD_POOL = 64
_WOULD_SUCCEED = "Request would have succeeded, but DryRun flag is set."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _dry_launch(ec2, subnet: str, marker: str, counts: list[int]) -> tuple[str, str]:
    """(code, message) of a dry-run launch with one interface per entry of ``counts``."""
    interfaces = [
        {"DeviceIndex": i, "NetworkCardIndex": 0, "SubnetId": subnet, "EnaQueueCount": n}
        for i, n in enumerate(counts)
    ]
    try:
        result = ec2.run_instances(
            DryRun=True, ImageId=_AMI, InstanceType=_TYPE, MinCount=1, MaxCount=1,
            NetworkInterfaces=interfaces,
            TagSpecifications=[{"ResourceType": "instance",
                                "Tags": [{"Key": "sim2real", "Value": marker}]}],
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a DryRun launch returned a result instead of an error: {result!r}")


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On m8a.4xlarge an interface takes at most 16 ENA queues and network card 0 at most 64 in all:
    a launch at each bound is accepted, and one queue past the card or the next power of two refused.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-enaq-")

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"

    vpc = ec2.create_vpc(CidrBlock="10.64.0.0/16", TagSpecifications=[{
        "ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": name},
                                        {"Key": "Name", "Value": name}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.64.8.0/24", AvailabilityZone=usable[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": [
                                   {"Key": "sim2real", "Value": name}]}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))

    at_interface = _dry_launch(ec2, subnet, name, [_PER_INTERFACE_MAX])
    assert at_interface == ("DryRunOperation", _WOULD_SUCCEED), (
        f"one interface at {_PER_INTERFACE_MAX} queues was answered {at_interface!r}"
    )
    over_interface = _dry_launch(ec2, subnet, name, [_PER_INTERFACE_MAX * 2])
    assert over_interface == ("InvalidParameterValue",
                              "The ENA queue count for an interface on network card 0 exceeds "
                              f"the maximum allowed value of {_PER_INTERFACE_MAX}"), (
        f"one interface at {_PER_INTERFACE_MAX * 2} queues was answered {over_interface!r}"
    )

    fill = _CARD_POOL // _PER_INTERFACE_MAX
    at_pool = _dry_launch(ec2, subnet, name, [_PER_INTERFACE_MAX] * fill)
    assert at_pool == ("DryRunOperation", _WOULD_SUCCEED), (
        f"{fill} interfaces summing to {_CARD_POOL} queues were answered {at_pool!r}"
    )
    over_pool = _dry_launch(ec2, subnet, name, [_PER_INTERFACE_MAX] * fill + [1])
    assert over_pool == ("InvalidParameterValue",
                         "The sum of ENA queue counts for all interfaces on network card 0 "
                         f"exceeds the maximum allowed value of {_CARD_POOL}"), (
        f"{fill + 1} interfaces summing to {_CARD_POOL + 1} queues were answered {over_pool!r}"
    )

    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:sim2real", "Values": [name]}])
    launched = [i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"]]
    assert launched == [], f"{len(launched)} instance(s) carry the dry-run launches' tag"

    again = _dry_launch(ec2, subnet, name, [_PER_INTERFACE_MAX] * fill)
    assert again == ("DryRunOperation", _WOULD_SUCCEED), (
        f"the accepted {_CARD_POOL}-queue launch, sent again, was answered {again!r}"
    )

    card = ec2.describe_instance_types(InstanceTypes=[_TYPE])["InstanceTypes"][0]["NetworkInfo"]
    published = [(c["NetworkCardIndex"], c.get("MaximumEnaQueueCountPerInterface"),
                  c.get("MaximumEnaQueueCount")) for c in card["NetworkCards"]]
    assert published == [(0, _PER_INTERFACE_MAX, _CARD_POOL)], (
        f"{_TYPE} publishes (card, per-interface, pool) {published!r}, not the bounds enforced"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
