"""ena-queue-sum-over-m6i-8xlarge-network-card-pool-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-sum-over-m6i-8xlarge-network-card-pool-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

# large-instance: AWS refuses the over-limit launch before placing it, and cleanup
# terminates any instance a target starts
_TYPE = "m6i.8xlarge"
_MAX_PER_INTERFACE = 32
_CARD_POOL = 64
_DRY_RUN_MESSAGE = "Request would have succeeded, but DryRun flag is set."


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected RunInstances to be refused, it returned {out!r}")


def _gone(fn, *codes):
    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return undo


def _al2023_image(ec2):
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "no available Amazon-owned AL2023 x86_64 image was listed"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _zone_offering(ec2, itype):
    offered = {
        o["Location"]
        for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}],
        )
        for o in page["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {itype}; offerings were {sorted(offered)!r}"
    return zones[0]


def _instances_in(ec2, vpc):
    return [
        i["InstanceId"]
        for page in ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}]
        )
        for r in page["Reservations"]
        for i in r["Instances"]
    ]


def _terminate_started(ctx, ec2, vpc):
    """Terminate whatever a target launched into the VPC and wait until it is gone."""
    def undo():
        started = _instances_in(ec2, vpc)
        if not started:
            return
        ec2.terminate_instances(InstanceIds=started)
        attempts = max(1, min(150, int((ctx.time_left() or 900.0) // 2)))
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=started, WaiterConfig={"Delay": 2, "MaxAttempts": attempts}
        )
    return undo


def _launch(ec2, image, subnet, name, counts, dry_run):
    return ec2.run_instances(
        DryRun=dry_run,
        ImageId=image,
        InstanceType=_TYPE,
        MinCount=1,
        MaxCount=1,
        NetworkInterfaces=[
            {"DeviceIndex": index, "SubnetId": subnet, "EnaQueueCount": count}
            for index, count in enumerate(counts)
        ],
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": [{"Key": "sim2real", "Value": name}]}
        ],
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On m6i.8xlarge the interfaces of network card 0 share a pool of 64 ENA queues: two
    interfaces of 32 fill it and launch, and one more queue on a third interface is refused
    at launch with nothing started.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-enaq-")
    tag = [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]

    vpc = ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert vpc.startswith("vpc-"), f"CreateVpc returned id {vpc!r}"

    zone = _zone_offering(ec2, _TYPE)
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.71.1.0/24",
        AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert subnet.startswith("subnet-"), f"CreateSubnet returned id {subnet!r}"

    image = _al2023_image(ec2)

    full = [_MAX_PER_INTERFACE, _CARD_POOL - _MAX_PER_INTERFACE]
    at_pool = _refusal(lambda: _launch(ec2, image, subnet, name, full, True))
    assert at_pool == ("DryRunOperation", _DRY_RUN_MESSAGE), (
        f"queue counts {full!r} on {_TYPE} answered {at_pool!r}, expected the dry-run pass"
    )

    over = full + [1]
    ctx.on_cleanup(_terminate_started(ctx, ec2, vpc))
    refused = _refusal(lambda: _launch(ec2, image, subnet, name, over, False))
    expected = (
        "InvalidParameterValue",
        "The sum of ENA queue counts for all interfaces on network card 0 exceeds the maximum"
        f" allowed value of {_CARD_POOL}",
    )
    assert refused == expected, f"queue counts {over!r} on {_TYPE} answered {refused!r}, expected {expected!r}"

    launched = _instances_in(ec2, vpc)
    assert launched == [], f"{len(launched)} instance(s) exist in the check's VPC after the refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
