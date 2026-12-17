"""ipv6-border-group-without-amazon-provided-block-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipv6-border-group-without-amazon-provided-block-rejected"
GROUP = "vpc-cidr-association"
SERVICES = ["ec2"]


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


_PRIMARY = "10.62.0.0/16"
_SECONDARY = "10.63.0.0/16"


def _associations(ec2, vpc_id: str) -> tuple[list[dict], list[dict]]:
    """The VPC's (IPv4, IPv6) CIDR block associations, read by its id."""
    vpcs = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"]
    assert len(vpcs) == 1, f"DescribeVpcs by id returned {len(vpcs)} VPCs"
    return vpcs[0].get("CidrBlockAssociationSet", []), vpcs[0].get("Ipv6CidrBlockAssociationSet", [])


def _wait_terminal(ec2, vpc_id: str, assoc_id: str, budget_s: float) -> dict:
    """Poll until the association reaches associated or failed, and return it."""
    deadline = time.monotonic() + budget_s
    while True:
        v4, v6 = _associations(ec2, vpc_id)
        match = [a for a in v4 + v6 if a["AssociationId"] == assoc_id]
        state = None
        if match:
            state = match[0].get("CidrBlockState", match[0].get("Ipv6CidrBlockState"))["State"]
        if state in ("associated", "failed"):
            return match[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"CIDR association still {state!r} after {budget_s:.0f}s")
        time.sleep(2)


def _disassociate(ec2, assoc_id: str):
    return _teardown(
        lambda: ec2.disassociate_vpc_cidr_block(AssociationId=assoc_id),
        "InvalidVpcCidrBlockAssociationId.NotFound",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Naming a network border group without setting AmazonProvidedIpv6CidrBlock is refused and
    associates nothing; the IPv4 block alone and the border group with the flag both succeed.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AssociateVpcCidrBlock.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-v6nbg-")
    vpc_id = ec2.create_vpc(
        CidrBlock=_PRIMARY,
        TagSpecifications=[{
            "ResourceType": "vpc",
            "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}],
        }],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned an id of unexpected shape: {vpc_id!r}"

    v4, v6 = _associations(ec2, vpc_id)
    assert [a["CidrBlock"] for a in v4] == [_PRIMARY] and v6 == [], (
        f"a new VPC lists IPv4 {[a['CidrBlock'] for a in v4]!r} and IPv6 {v6!r}"
    )

    border_group = ctx.region
    got = _refusal(
        lambda: ec2.associate_vpc_cidr_block(
            VpcId=vpc_id, CidrBlock=_SECONDARY, Ipv6CidrBlockNetworkBorderGroup=border_group
        )
    )
    expected = (
        "InvalidParameterCombination",
        "When specifying ipv6CidrBlockNetworkBorderGroup you must set amazonProvidedIpv6CidrBlock to true",
    )
    assert got == expected, (
        f"a border group without AmazonProvidedIpv6CidrBlock answered {got!r}, expected {expected!r}"
    )

    v4, v6 = _associations(ec2, vpc_id)
    assert [a["CidrBlock"] for a in v4] == [_PRIMARY] and v6 == [], (
        f"the refused request changed the VPC: IPv4 {[a['CidrBlock'] for a in v4]!r}, IPv6 {v6!r}"
    )

    left = ctx.time_left()
    left = 300.0 if left is None else left
    budget = max(5.0, min(180.0, left - 60.0))

    # Neighbour without the border group: the same IPv4 block is accepted.
    v4_assoc = ec2.associate_vpc_cidr_block(VpcId=vpc_id, CidrBlock=_SECONDARY)["CidrBlockAssociation"]
    v4_id = v4_assoc["AssociationId"]
    assert v4_id.startswith("vpc-cidr-assoc-"), f"association id has unexpected shape: {v4_id!r}"
    ctx.on_cleanup(_disassociate(ec2, v4_id))
    v4_final = _wait_terminal(ec2, vpc_id, v4_id, budget)
    assert v4_final["CidrBlockState"]["State"] == "associated", (
        f"the {_SECONDARY} association ended {v4_final['CidrBlockState']!r}"
    )
    assert v4_final["CidrBlock"] == _SECONDARY, f"associated block is {v4_final['CidrBlock']!r}"

    # Neighbour with the flag: the border group is accepted on an Amazon-provided block.
    v6_assoc = ec2.associate_vpc_cidr_block(
        VpcId=vpc_id, Ipv6CidrBlockNetworkBorderGroup=border_group, AmazonProvidedIpv6CidrBlock=True
    )["Ipv6CidrBlockAssociation"]
    v6_id = v6_assoc["AssociationId"]
    assert v6_id.startswith("vpc-cidr-assoc-"), f"association id has unexpected shape: {v6_id!r}"
    ctx.on_cleanup(_disassociate(ec2, v6_id))
    v6_final = _wait_terminal(ec2, vpc_id, v6_id, budget)
    assert v6_final["Ipv6CidrBlockState"]["State"] == "associated", (
        f"the IPv6 association ended {v6_final['Ipv6CidrBlockState']!r}"
    )
    assert v6_final["NetworkBorderGroup"] == border_group, (
        f"association reports border group {v6_final['NetworkBorderGroup']!r}, expected {border_group!r}"
    )
    block = v6_final["Ipv6CidrBlock"]
    assert block.endswith("/56"), f"an Amazon-provided block should be a /56, got {block!r}"
    assert v6_final.get("Ipv6Pool") == "Amazon", f"association reports pool {v6_final.get('Ipv6Pool')!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
