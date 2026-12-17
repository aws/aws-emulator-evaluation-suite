"""m8idn-metal-48xl-ena-queue-interface-and-card-pool-overflow-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m8idn-metal-48xl-ena-queue-interface-and-card-pool-overflow-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

# large-instance: the type is the subject of the limit and is only ever sent with DryRun.
_METAL = "m8idn.metal-48xl"
# Documented per-interface maximum and network card 0 queue pool for m8idn.metal-48xl.
_IFACE_CAP = 128
_CARD_POOL = 768
_WOULD_SUCCEED = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _outcome(fn) -> tuple[str, str]:
    """(code, message) a DryRun launch raises; one that returns would have launched, and fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a DryRun launch returned instead of raising: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """m8idn.metal-48xl caps one interface at 128 ENA queues and network card 0 at 768 in all:
    six interfaces of 128 pass validation, a seventh or a single interface of 129 is refused.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    stamp = ctx.unique_name("sim2real-enapool-")
    labels = [{"Key": "sim2real", "Value": stamp}]

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_METAL]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"] if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_METAL}; offerings were {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.94.0.0/16",
                            TagSpecifications=[{"ResourceType": "vpc", "Tags": labels}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"vpc id has shape {vpc_id[:4]!r}, expected vpc-"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.94.16.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=[{"ResourceType": "subnet", "Tags": labels}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert subnet_id.startswith("subnet-"), f"subnet id has shape {subnet_id[:7]!r}, expected subnet-"

    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert images, "no Amazon-owned AL2023 x86_64 image is available in this region"
    ami = max(images, key=lambda i: i["CreationDate"])["ImageId"]

    def dry(counts: list[int]):
        nics = [{"DeviceIndex": i, "SubnetId": subnet_id, "EnaQueueCount": c} for i, c in enumerate(counts)]
        return _outcome(lambda: ec2.run_instances(
            ImageId=ami, InstanceType=_METAL, MinCount=1, MaxCount=1, DryRun=True, NetworkInterfaces=nics))

    one_at_cap = dry([_IFACE_CAP])
    assert one_at_cap == _WOULD_SUCCEED, f"one interface of {_IFACE_CAP} queues gave {one_at_cap!r}"
    one_over = dry([_IFACE_CAP + 1])
    assert one_over == ("InvalidParameterValue",
                        f"The ENA queue count for an interface on network card 0 exceeds the maximum "
                        f"allowed value of {_IFACE_CAP}"), f"one interface of {_IFACE_CAP + 1} gave {one_over!r}"

    fill = _CARD_POOL // _IFACE_CAP
    full_card = dry([_IFACE_CAP] * fill)
    assert full_card == _WOULD_SUCCEED, f"{fill} interfaces of {_IFACE_CAP} queues gave {full_card!r}"
    overflow = dry([_IFACE_CAP] * (fill + 1))
    assert overflow == ("InvalidParameterValue",
                        f"The sum of ENA queue counts for all interfaces on network card 0 exceeds the "
                        f"maximum allowed value of {_CARD_POOL}"), (
        f"{fill + 1} interfaces of {_IFACE_CAP} queues gave {overflow!r}")

    launched = [i["InstanceId"] for r in ec2.describe_instances(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["Reservations"] for i in r["Instances"]]
    assert launched == [], f"DryRun launches left {len(launched)} instance(s) in the subnet"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
