"""subnet-group-update-adding-an-ipv6-only-subnet-to-ipv4-subnets-rejected."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subnet-group-update-adding-an-ipv6-only-subnet-to-ipv4-subnets-rejected"
GROUP = "subnet-groups"
SERVICES = ["ec2", "memorydb"]


def _teardown(undo, *not_found: str):
    """Run ``undo`` at cleanup; only the resource's own not-found codes count as gone."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _run


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _labels(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _associated_ipv6(ec2, vpc_id: str, budget_s: float) -> ipaddress.IPv6Network:
    """Poll the VPC until its Amazon-provided IPv6 block is associated, and return it."""
    deadline = time.monotonic() + budget_s
    while True:
        assoc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0].get("Ipv6CidrBlockAssociationSet", [])
        ready = [a["Ipv6CidrBlock"] for a in assoc
                 if a["Ipv6CidrBlockState"]["State"] == "associated"]
        if ready:
            return ipaddress.IPv6Network(ready[0])
        if time.monotonic() > deadline:
            raise AssertionError(f"no associated IPv6 block on the VPC: {assoc!r}")
        time.sleep(2.0)


def _members(mdb, name: str) -> set[str]:
    group = mdb.describe_subnet_groups(SubnetGroupName=name)["SubnetGroups"][0]
    return {s["Identifier"] for s in group["Subnets"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Adding an IPv6-only EC2 subnet to a subnet group of IPv4 subnets is refused and leaves the
    group's subnets as they were, while adding a dual-stack subnet of the same VPC is accepted.

    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/subnetgroups.ipv6.html
    """
    ec2 = ctx.client("ec2")
    mdb = ctx.client("memorydb")
    stem = ctx.unique_name("sim2real-xsvc-mix-")

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"fewer than two available zones in the Region: {zones!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.77.0.0/16", AmazonProvidedIpv6CidrBlock=True,
                            TagSpecifications=_labels("vpc", stem))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    left = ctx.time_left()
    block = _associated_ipv6(ec2, vpc_id, 120.0 if left is None else max(5.0, min(120.0, left - 120)))
    sixty_fours = list(block.subnets(new_prefix=64))

    def _make_subnet(label: str, zone: str, **shape) -> str:
        sid = ec2.create_subnet(VpcId=vpc_id, AvailabilityZone=zone,
                                TagSpecifications=_labels("subnet", f"{stem}-{label}"),
                                **shape)["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        return sid

    ipv4_only = _make_subnet("v4", zones[0], CidrBlock="10.77.1.0/24")
    dual = _make_subnet("dual", zones[1], CidrBlock="10.77.2.0/24",
                        Ipv6CidrBlock=str(sixty_fours[3]))
    ipv6_only = _make_subnet("v6", zones[1], Ipv6Native=True, Ipv6CidrBlock=str(sixty_fours[4]))

    group = f"{stem}-grp"
    mdb.create_subnet_group(SubnetGroupName=group, SubnetIds=[ipv4_only],
                            Description="sim2real mixed network types",
                            Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda n=group: mdb.delete_subnet_group(SubnetGroupName=n),
                             "SubnetGroupNotFoundFault"))
    assert _members(mdb, group) == {ipv4_only}, "the new group does not hold its one subnet"

    code, message = _refusal(lambda: mdb.update_subnet_group(
        SubnetGroupName=group, SubnetIds=[ipv4_only, ipv6_only]))
    assert code == "SubnetNotAllowedFault", (
        f"adding an IPv6-only subnet was refused with {code!r}: {message!r}")
    assert message == "All the subnets in the SubnetGroup should be either ipv6 native or ipv4 native", (
        f"refusal message was {message!r}")
    held = _members(mdb, group)
    assert held == {ipv4_only}, f"after the refusal the group holds {sorted(held)!r}"

    # The legal neighbour: a dual-stack subnet joins IPv4 subnets.
    updated = mdb.update_subnet_group(SubnetGroupName=group, SubnetIds=[ipv4_only, dual])
    listed = {s["Identifier"] for s in updated["SubnetGroup"]["Subnets"]}
    assert listed == {ipv4_only, dual}, f"the accepted update lists {sorted(listed)!r}"
    held = _members(mdb, group)
    assert held == {ipv4_only, dual}, f"the group read back holds {sorted(held)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
