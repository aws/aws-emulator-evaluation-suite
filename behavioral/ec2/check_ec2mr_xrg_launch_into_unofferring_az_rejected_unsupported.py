"""ec2mr-xrg-launch-into-unofferring-az-rejected-unsupported."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-xrg-launch-into-unofferring-az-rejected-unsupported"
GROUP = 'cross-region-instance-inventory'
SERVICES = ['ec2']


def _offered_azs(ec2, instance_type: str) -> list[str]:
    offerings = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}],
    )["InstanceTypeOfferings"]
    return sorted(o["Location"] for o in offerings)


def _tagspec(kind: str) -> list[dict]:
    """Tag at create, in the same call: a tag is the only handle cleanup has on an EC2 resource."""
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "ec2mr-xrg"}]}]


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances into an AZ that does not offer t3.micro is refused with Unsupported rather than
    silently relocated, while the identical request into an offered AZ still succeeds."""
    # us-east-1: the one region where describe_availability_zones and
    # describe_instance_type_offerings disagree for t3.micro.
    region = "us-east-1"
    ec2 = ctx.client("ec2", region=region)
    instance_type = "t3.micro"

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones()["AvailabilityZones"])
    offered = _offered_azs(ec2, instance_type)
    assert len(offered) > 0, f"no availability zone in {region!r} offers {instance_type}"
    assert set(offered) <= set(zones), (
        f"{instance_type} is offered in {sorted(set(offered) - set(zones))!r}, which "
        f"describe_availability_zones does not list among {zones!r}"
    )

    unofferring = sorted(set(zones) - set(offered))
    assert len(unofferring) > 0, (
        f"every zone in {region!r} {zones!r} offers {instance_type}, so this region no longer "
        f"expresses the offerings boundary — the check needs a region where the two sets differ"
    )
    target_az = unofferring[0]
    vpc = ec2.create_vpc(CidrBlock="10.81.0.0/16", TagSpecifications=_tagspec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=vpc))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )

    bad_subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.81.1.0/24", AvailabilityZone=target_az,
        TagSpecifications=_tagspec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: ec2.delete_subnet(SubnetId=bad_subnet))

    images = ec2.describe_images(
        Owners=["amazon"], Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert len(images) > 0, "no available al2023 x86_64 AMI is published to this account"
    ami = max(images, key=lambda i: i["CreationDate"])["ImageId"]

    # The negative. A subnet in an unofferring AZ is a legal subnet; only the launch is refused.
    try:
        ec2.run_instances(
            ImageId=ami, InstanceType=instance_type, MinCount=1, MaxCount=1, SubnetId=bad_subnet,
        )
        raise AssertionError(
            f"launching {instance_type} into {target_az!r}, which describe_instance_type_offerings "
            f"reports as not offering it (offered: {offered!r}), succeeded — real AWS refuses this "
            f"with Unsupported, so an emulator that accepts it hides the constraint entirely"
        )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        assert code == "Unsupported", (
            f"launching {instance_type} into the unofferring zone {target_az!r} raised {code!r}, "
            f"expected 'Unsupported'"
        )
        msg = exc.response["Error"]["Message"]
        expected_msg = (
            f"Your requested instance type ({instance_type}) is not supported "
            f"in your requested Availability Zone ({target_az}). Please retry your request by "
            f"not specifying an Availability Zone or choosing {', '.join(offered)}."
        )
        assert msg == expected_msg, f"expected message {expected_msg!r}, got {msg!r}"

    # Nothing was launched by the refused call.
    running = ec2.describe_instances(
        Filters=[{"Name": "subnet-id", "Values": [bad_subnet]},
                 {"Name": "instance-state-name", "Values": ["pending", "running"]}]
    )["Reservations"]
    assert running == [], (
        f"the refused launch left instances in {bad_subnet!r}: "
        f"{[i['InstanceId'] for r in running for i in r['Instances']]!r}"
    )

    # Positive control: a subnet in an OFFERED zone accepts the very same request shape. Without
    # it, an emulator refusing every RunInstances would pass. DryRun keeps the control free of an
    # instance, and DryRunOperation is the service confirming the request would have succeeded.
    good_subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.81.2.0/24", AvailabilityZone=offered[0],
        TagSpecifications=_tagspec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: ec2.delete_subnet(SubnetId=good_subnet))

    try:
        ec2.run_instances(
            ImageId=ami, InstanceType=instance_type, MinCount=1, MaxCount=1,
            SubnetId=good_subnet, DryRun=True,
        )
        raise AssertionError(
            "a DryRun RunInstances returned without raising; the service must always signal a dry "
            "run through an error, so this response cannot be interpreted"
        )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        assert code == "DryRunOperation", (
            f"the control launch into the offered zone {offered[0]!r} raised {code!r}, expected "
            f"'DryRunOperation' — the same request shape must be accepted there"
        )
        msg = exc.response["Error"]["Message"]
        expected_msg = "Request would have succeeded, but DryRun flag is set."
        assert msg == expected_msg, f"expected message {expected_msg!r}, got {msg!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
