"""ec2mr-xrg-private-subnet-instance-omits-public-ip."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-xrg-private-subnet-instance-omits-public-ip"
GROUP = 'cross-region-instance-inventory'
SERVICES = ['ec2']

_INSTANCE_DEADLINE_S = 600


def _latest_al2023(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"], Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert len(images) > 0, "no available al2023 x86_64 AMI is published to this account"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _offered_azs(ec2, instance_type: str) -> list[str]:
    offerings = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}],
    )["InstanceTypeOfferings"]
    return sorted(o["Location"] for o in offerings)


def _tagspec(kind: str) -> list[dict]:
    """Tag at create, in the same call: a tag is the only handle cleanup has on an EC2 resource."""
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "ec2mr-xrg"}]}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An instance in a private subnet has NO PublicIpAddress key, while a public-subnet one does.

    MapPublicIpOnLaunch=false must produce an absent key, not "" or None, since a caller checking
    `"PublicIpAddress" in instance` reads either as reachable.
    """
    ec2 = ctx.client("ec2")
    instance_type = "t3.micro"
    azs = _offered_azs(ec2, instance_type)
    assert len(azs) > 0, f"no availability zone in {ctx.region!r} offers {instance_type}"
    az = azs[0]

    vpc = ec2.create_vpc(CidrBlock="10.87.0.0/16", TagSpecifications=_tagspec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=vpc))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )

    # A public subnet needs an internet gateway attached to the VPC before a public IP is assigned.
    igw = ec2.create_internet_gateway(TagSpecifications=_tagspec("internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw))
    ctx.on_cleanup(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)

    private_subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.87.1.0/24", AvailabilityZone=az,
        TagSpecifications=_tagspec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: ec2.delete_subnet(SubnetId=private_subnet))

    public_subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.87.2.0/24", AvailabilityZone=az,
        TagSpecifications=_tagspec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: ec2.delete_subnet(SubnetId=public_subnet))
    ec2.modify_subnet_attribute(
        SubnetId=public_subnet, MapPublicIpOnLaunch={"Value": True}
    )

    # The two subnets differ in exactly one declared property.
    attrs = {
        s["SubnetId"]: s["MapPublicIpOnLaunch"]
        for s in ec2.describe_subnets(SubnetIds=[private_subnet, public_subnet])["Subnets"]
    }
    assert attrs == {private_subnet: False, public_subnet: True}, (
        f"the subnets report MapPublicIpOnLaunch {attrs!r}, expected {private_subnet!r} False and "
        f"{public_subnet!r} True — a new subnet must default to False and the modify must stick"
    )

    ami = _latest_al2023(ec2)
    launched: list[str] = []

    def _terminate_net() -> None:
        if not launched:
            return
        try:
            ec2.terminate_instances(InstanceIds=launched)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            return
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=launched,
            WaiterConfig={"Delay": 2, "MaxAttempts": _INSTANCE_DEADLINE_S // 2},
        )

    ctx.on_cleanup(_terminate_net)

    placed: dict[str, str] = {}
    for label, subnet in (("private", private_subnet), ("public", public_subnet)):
        out = ec2.run_instances(
            ImageId=ami, InstanceType=instance_type, MinCount=1, MaxCount=1, SubnetId=subnet,
            TagSpecifications=_tagspec("instance"),
        )
        iid = out["Instances"][0]["InstanceId"]
        placed[label] = iid
        launched.append(iid)

    ec2.get_waiter("instance_running").wait(
        InstanceIds=launched,
        WaiterConfig={"Delay": 2, "MaxAttempts": _INSTANCE_DEADLINE_S // 2},
    )

    described = {
        i["InstanceId"]: i
        for r in ec2.describe_instances(InstanceIds=launched)["Reservations"]
        for i in r["Instances"]
    }

    private = described[placed["private"]]
    public = described[placed["public"]]

    # The claim: the key is ABSENT, not present-and-empty and not present-and-null.
    assert "PublicIpAddress" not in private, (
        f"the private-subnet instance {placed['private']!r} reports "
        f"PublicIpAddress={private.get('PublicIpAddress')!r}; the key must be absent entirely, "
        f"because a caller testing `'PublicIpAddress' in instance` reads any present value — "
        f"including None or the empty string — as reachable"
    )
    assert "PublicDnsName" in public or "PublicIpAddress" in public, (
        f"the public-subnet instance {placed['public']!r} reports neither PublicIpAddress nor "
        f"PublicDnsName, so the control cannot distinguish the two subnets"
    )

    # Positive control: the public-subnet instance DOES carry a public address, which is what
    # isolates MapPublicIpOnLaunch as the cause rather than the field never being populated at all.
    assert public.get("PublicIpAddress"), (
        f"the public-subnet instance {placed['public']!r} has PublicIpAddress "
        f"{public.get('PublicIpAddress')!r}; a subnet with MapPublicIpOnLaunch=True must assign one"
    )

    # Both instances DO have a private address — the omission is specific to the public field.
    for label, inst in (("private", private), ("public", public)):
        assert inst.get("PrivateIpAddress"), (
            f"the {label}-subnet instance {inst['InstanceId']!r} has no PrivateIpAddress "
            f"({inst.get('PrivateIpAddress')!r}); every instance in a subnet gets one"
        )
    assert private["PrivateIpAddress"] != public["PrivateIpAddress"], (
        f"both instances report the same private address {private['PrivateIpAddress']!r} despite "
        f"being in different subnets"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
