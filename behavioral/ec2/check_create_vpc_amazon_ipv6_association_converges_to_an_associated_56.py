"""create-vpc-amazon-ipv6-association-converges-to-an-associated-56."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-vpc-amazon-ipv6-association-converges-to-an-associated-56"
GROUP = "vpc-ipv6"
SERVICES = ["ec2"]

_VPC_CIDR = "10.77.0.0/16"
_ASSOC_ID = re.compile(r"vpc-cidr-assoc-[0-9a-f]{8,17}")
_STARTING = ("associating", "associated")


def _undo(fn, *gone: str):
    """A cleanup that raises on any failure but the resource's own not-found codes."""
    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_it


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateVpc with AmazonProvidedIpv6CidrBlock answers one IPv6 association that starts
    associating and converges, under the same AssociationId, to an associated Amazon /56.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateVpc.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-v6assoc-")

    vpc = ec2.create_vpc(
        CidrBlock=_VPC_CIDR, AmazonProvidedIpv6CidrBlock=True,
        TagSpecifications=[{"ResourceType": "vpc",
                            "Tags": [{"Key": "sim2real", "Value": CHECK},
                                     {"Key": "Name", "Value": name}]}],
    )["Vpc"]
    vpc_id = vpc["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    started = vpc["Ipv6CidrBlockAssociationSet"]
    assert len(started) == 1, f"CreateVpc answered {len(started)} IPv6 associations: {started!r}"
    first = started[0]
    assoc_id = first["AssociationId"]
    assert _ASSOC_ID.fullmatch(assoc_id), f"the IPv6 association id reads {assoc_id!r}"
    assert first["Ipv6CidrBlockState"]["State"] in _STARTING, (
        f"CreateVpc answered the IPv6 association in state {first['Ipv6CidrBlockState']!r}"
    )

    deadline = time.monotonic() + 120
    while True:
        assocs = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0].get("Ipv6CidrBlockAssociationSet", [])
        if any(a["Ipv6CidrBlockState"]["State"] == "associated" for a in assocs):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the IPv6 association never reached associated: {assocs!r}")
        time.sleep(2)

    assert [a["AssociationId"] for a in assocs] == [assoc_id], (
        f"DescribeVpcs lists associations {[a['AssociationId'] for a in assocs]!r}; expected only "
        f"the one CreateVpc answered"
    )
    done = assocs[0]
    block = ipaddress.ip_network(done["Ipv6CidrBlock"])
    assert (block.version, block.prefixlen) == (6, 56), f"the associated block is {block}"
    assert str(block) == done["Ipv6CidrBlock"], (
        f"the block {done['Ipv6CidrBlock']!r} is not in canonical network form"
    )
    assert block.is_global, f"the Amazon-provided block {block} is not a global unicast range"
    assert (done["Ipv6Pool"], done["NetworkBorderGroup"]) == ("Amazon", ctx.region), (
        f"the association reads pool {done.get('Ipv6Pool')!r} and border group "
        f"{done.get('NetworkBorderGroup')!r}; expected 'Amazon' and {ctx.region!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
