"""ec2mr-usg-eni-attachment-moves-sg-into-used-set."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-usg-eni-attachment-moves-sg-into-used-set"
GROUP = 'security-group-usage-derivation'
SERVICES = ['ec2']


def _attached_group_ids(ec2) -> set:
    """The union of every group id named by any ENI — the 'used' set."""
    attached = set()
    assert ec2.can_paginate("describe_network_interfaces") is True, (
        "describe_network_interfaces is not pageable on this client, so the hook's paginated "
        "enumeration cannot be reproduced"
    )
    for page in ec2.get_paginator("describe_network_interfaces").paginate():
        for eni in page["NetworkInterfaces"]:
            for grp in eni.get("Groups", []):
                attached.add(grp["GroupId"])
    return attached


def _tagspec(kind: str) -> list[dict]:
    """Tag at create, in the same call: a tag is the only handle cleanup has on an EC2 resource."""
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "ec2mr-usg"}]}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Attaching an ENI moves a group into the used set, and detaching moves it back out.

    The round trip is the real claim: an emulator that reports every group as attached also
    passes the one-way "attaching made it appear" form.
    """
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.74.0.0/16", TagSpecifications=_tagspec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=vpc))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )

    # Derive the AZ from the offerings API rather than letting the service choose: an omitted AZ
    # can land on one that does not offer the instance types this estate uses.
    offerings = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
    )["InstanceTypeOfferings"]
    azs = sorted(o["Location"] for o in offerings)
    assert len(azs) > 0, f"no availability zone in {ctx.region!r} offers t3.micro"

    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.74.1.0/24", AvailabilityZone=azs[0],
        TagSpecifications=_tagspec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: ec2.delete_subnet(SubnetId=subnet))

    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-usg-eni-"),
        Description="moves between the unused and used sets", VpcId=vpc,
        TagSpecifications=_tagspec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: ec2.delete_security_group(GroupId=sg))

    # Before: the group exists but no ENI names it.
    assert sg not in _attached_group_ids(ec2), (
        f"security group {sg!r} appears in the ENI-attached set immediately after creation, before "
        f"any network interface referenced it"
    )

    eni = ec2.create_network_interface(
        SubnetId=subnet, Groups=[sg], Description="sim2real usg attachment probe",
        TagSpecifications=_tagspec("network-interface"),
    )["NetworkInterface"]["NetworkInterfaceId"]
    deleted = {"done": False}

    def _delete_eni_net() -> None:
        if deleted["done"]:
            return
        try:
            ec2.delete_network_interface(NetworkInterfaceId=eni)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidNetworkInterfaceID.NotFound":
                raise

    ctx.on_cleanup(_delete_eni_net)
    ec2.get_waiter("network_interface_available").wait(
        NetworkInterfaceIds=[eni], WaiterConfig={"Delay": 2, "MaxAttempts": 100}
    )

    # After attaching: the group is in the used set.
    assert sg in _attached_group_ids(ec2), (
        f"security group {sg!r} is absent from the ENI-attached set after network interface "
        f"{eni!r} was created with it — an unused-group inventory would still call it unused"
    )

    # The ENI reports the group on its own record too, not only in the aggregate.
    groups = ec2.describe_network_interfaces(
        NetworkInterfaceIds=[eni]
    )["NetworkInterfaces"][0]["Groups"]
    assert [g["GroupId"] for g in groups] == [sg], (
        f"ENI {eni!r} reports groups {[g.get('GroupId') for g in groups]!r}, expected exactly "
        f"[{sg!r}]"
    )

    # After detaching: back out of the used set. This is the direction that fails on an emulator
    # which never removes anything from the derived set.
    ec2.delete_network_interface(NetworkInterfaceId=eni)
    deleted["done"] = True
    assert sg not in _attached_group_ids(ec2), (
        f"security group {sg!r} is still in the ENI-attached set after network interface {eni!r} "
        f"was deleted — the used set must shrink as well as grow"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
