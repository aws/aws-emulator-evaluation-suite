"""ena-queues-m8gb-12xlarge-one-queue-past-card-pool-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queues-m8gb-12xlarge-one-queue-past-card-pool-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

# large-instance: the bounds asserted are this type's own; every launch is a DryRun and none runs
INSTANCE_TYPE = "m8gb.12xlarge"
GRAVITON_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
INTERFACE_LIMIT = 64
POOL_LIMIT = 192
DRY_RUN_OK = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")


def _undo(fn, missing_code: str):
    """Cleanup that calls ``fn`` and tolerates only ``missing_code``."""

    def cleanup() -> None:
        try:
            fn()
        except ClientError as err:
            if err.response["Error"]["Code"] != missing_code:
                raise

    return cleanup


def _answer(ec2, subnet_id: str, label: str, queues: tuple[int, ...]) -> tuple[str, str]:
    """The error a DryRun RunInstances returns for interfaces with these queue counts on card 0."""
    try:
        reply = ec2.run_instances(
            DryRun=True, ImageId=GRAVITON_IMAGE, InstanceType=INSTANCE_TYPE,
            MinCount=1, MaxCount=1,
            NetworkInterfaces=[{"DeviceIndex": idx, "NetworkCardIndex": 0, "SubnetId": subnet_id,
                                "EnaQueueCount": q} for idx, q in enumerate(queues)],
            TagSpecifications=[{"ResourceType": "instance",
                                "Tags": [{"Key": "sim2real", "Value": label}]}],
        )
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"DryRun RunInstances answered without an error: {reply!r}")


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """m8gb.12xlarge caps an interface at 64 ENA queues and card 0 at 192: three interfaces at 64
    are accepted, a fourth asking for a single queue is refused, as is one interface at 128.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-behav-enapool-")

    zones_with_type = {row["Location"] for row in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}],
    )["InstanceTypeOfferings"]}
    live_zones = sorted(az["ZoneName"] for az in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    zones = [z for z in live_zones if z in zones_with_type]
    assert zones, f"{INSTANCE_TYPE} is offered in {sorted(zones_with_type)!r}, none available"

    tagging = [{"Key": "sim2real", "Value": label}]
    vpc_id = ec2.create_vpc(CidrBlock="10.192.0.0/20", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tagging}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.192.1.0/24",
                                  AvailabilityZone=zones[0], TagSpecifications=[
                                      {"ResourceType": "subnet", "Tags": tagging}],
                                  )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                         "InvalidSubnetID.NotFound"))

    full = (INTERFACE_LIMIT,) * (POOL_LIMIT // INTERFACE_LIMIT)
    first = _answer(ec2, subnet_id, label, full)
    assert first == DRY_RUN_OK, f"{len(full)} interfaces at {INTERFACE_LIMIT} got {first!r}"

    one_past = _answer(ec2, subnet_id, label, full + (1,))
    want_pool = ("InvalidParameterValue", "The sum of ENA queue counts for all interfaces on "
                 f"network card 0 exceeds the maximum allowed value of {POOL_LIMIT}")
    assert one_past == want_pool, f"{POOL_LIMIT + 1} queues on card 0 got {one_past!r}"

    doubled = _answer(ec2, subnet_id, label, (INTERFACE_LIMIT * 2,))
    want_interface = ("InvalidParameterValue", "The ENA queue count for an interface on network "
                      f"card 0 exceeds the maximum allowed value of {INTERFACE_LIMIT}")
    assert doubled == want_interface, f"one interface at {INTERFACE_LIMIT * 2} got {doubled!r}"

    found = [inst["InstanceId"]
             for page in ec2.get_paginator("describe_instances").paginate(
                 Filters=[{"Name": "tag:sim2real", "Values": [label]}])
             for res in page["Reservations"] for inst in res["Instances"]]
    assert not found, f"the refused launches left {len(found)} tagged instance(s)"

    repeat = _answer(ec2, subnet_id, label, full)
    assert repeat == DRY_RUN_OK, f"the {POOL_LIMIT}-queue launch repeated got {repeat!r}"

    cards = ec2.describe_instance_types(
        InstanceTypes=[INSTANCE_TYPE])["InstanceTypes"][0]["NetworkInfo"]["NetworkCards"]
    bounds = {c["NetworkCardIndex"]: (c.get("MaximumEnaQueueCountPerInterface"),
                                      c.get("MaximumEnaQueueCount")) for c in cards}
    assert bounds == {0: (INTERFACE_LIMIT, POOL_LIMIT)}, (
        f"DescribeInstanceTypes reports per-card bounds {bounds!r}, unlike the enforced ones"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
