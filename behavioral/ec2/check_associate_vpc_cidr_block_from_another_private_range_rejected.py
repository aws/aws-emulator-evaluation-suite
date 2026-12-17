"""associate-vpc-cidr-block-from-another-private-range-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-vpc-cidr-block-from-another-private-range-rejected"
GROUP = "vpc-cidr"
SERVICES = ["ec2"]

PRIMARY = "10.0.0.0/16"
# Another RFC 1918 range: restricted beside a 10.0.0.0/8 primary.
FOREIGN_RANGE = "192.168.0.0/24"
# Inside 10.0.0.0/8 and not overlapping the primary: the permitted neighbour.
NEIGHBOUR = "10.1.0.0/24"

_ASSOC_ID = re.compile(r"vpc-cidr-assoc-[0-9a-f]{8,17}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _live_blocks(ec2, vpc_id: str) -> dict[str, str]:
    """CIDR -> association state for every association not yet disassociated."""
    vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
    return {
        a["CidrBlock"]: a["CidrBlockState"]["State"]
        for a in vpc["CidrBlockAssociationSet"]
        if a["CidrBlockState"]["State"] != "disassociated"
    }


def _until(read, want, *, budget_s: float = 120.0):
    """Poll ``read()`` until it equals ``want``; raise with the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"expected {want!r} within {budget_s}s, last read {got!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A VPC whose primary block is in 10.0.0.0/8 refuses the secondary block 192.168.0.0/24,
    while a non-overlapping 10.x block is associated and routed locally.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/vpc-cidr-blocks.html
    """
    ec2 = ctx.client("ec2")
    made = ec2.create_vpc(
        CidrBlock=PRIMARY,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-cidr-")},
        ]}],
    )["Vpc"]
    vpc_id = made["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VpcId {vpc_id!r} has the wrong form"

    primary = made["CidrBlockAssociationSet"]
    assert [(a["CidrBlock"], a["CidrBlockState"]["State"]) for a in primary] == [
        (PRIMARY, "associated")
    ], f"CreateVpc returned the association set {primary!r}"
    assert _ASSOC_ID.fullmatch(primary[0]["AssociationId"]), (
        f"primary AssociationId {primary[0]['AssociationId']!r} has the wrong form"
    )
    _until(lambda: _live_blocks(ec2, vpc_id), {PRIMARY: "associated"})

    code, msg = _refusal(
        lambda: ec2.associate_vpc_cidr_block(VpcId=vpc_id, CidrBlock=FOREIGN_RANGE)
    )
    assert code == "InvalidVpc.Range", f"associating {FOREIGN_RANGE} answered code {code!r}"
    assert msg == (
        f"The CIDR '{FOREIGN_RANGE}' is restricted. Use a CIDR from the same private address "
        f"range as the current VPC CIDR, or use a publicly-routable CIDR. For additional "
        f"restrictions, see https://docs.aws.amazon.com/vpc/latest/userguide/vpc-cidr-blocks.html"
    ), f"associating {FOREIGN_RANGE} answered message {msg!r}"
    after_refusal = _live_blocks(ec2, vpc_id)
    assert after_refusal == {PRIMARY: "associated"}, (
        f"the refused block left an association: {after_refusal!r}"
    )

    added = ec2.associate_vpc_cidr_block(VpcId=vpc_id, CidrBlock=NEIGHBOUR)["CidrBlockAssociation"]
    assert added["CidrBlock"] == NEIGHBOUR, f"association names {added['CidrBlock']!r}"
    assert _ASSOC_ID.fullmatch(added["AssociationId"]), (
        f"secondary AssociationId {added['AssociationId']!r} has the wrong form"
    )
    assert added["AssociationId"] != primary[0]["AssociationId"], "secondary reused the primary id"
    assert added["CidrBlockState"]["State"] in ("associating", "associated"), (
        f"the starting association state was {added['CidrBlockState']['State']!r}"
    )
    _until(lambda: _live_blocks(ec2, vpc_id), {PRIMARY: "associated", NEIGHBOUR: "associated"})

    def local_routes() -> set[str]:
        tables = ec2.describe_route_tables(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]},
                     {"Name": "association.main", "Values": ["true"]}]
        )["RouteTables"]
        return {
            r.get("DestinationCidrBlock")
            for t in tables for r in t["Routes"] if r.get("GatewayId") == "local"
        }

    _until(local_routes, {PRIMARY, NEIGHBOUR})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
