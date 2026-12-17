"""accept-vpc-peering-connection-without-its-id-rejected-and-the-request-stays-pending."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "accept-vpc-peering-connection-without-its-id-rejected-and-the-request-stays-pending"
GROUP = "vpc-peering"
SERVICES = ["ec2"]

_REQUESTER_CIDR = "10.71.0.0/16"
_ACCEPTER_CIDR = "10.72.0.0/16"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it returned {out!r}")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _peering_status(ec2, pcx: str) -> str:
    found = ec2.describe_vpc_peering_connections(VpcPeeringConnectionIds=[pcx])
    return found["VpcPeeringConnections"][0]["Status"]["Code"]


def _await_status(ec2, pcx: str, wanted: str, budget_s: float = 120.0) -> str:
    """Poll the peering until its status is ``wanted``; raise with the last status otherwise."""
    deadline = time.monotonic() + budget_s
    status = ""
    while True:
        try:
            status = _peering_status(ec2, pcx)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidVpcPeeringConnectionID.NotFound":
                raise
            status = "not-visible"
        if status == wanted:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"peering stayed {status!r}, never reached {wanted!r}")
        time.sleep(2)


def _delete_peering(ec2, pcx: str) -> None:
    ec2.delete_vpc_peering_connection(VpcPeeringConnectionId=pcx)
    _await_status(ec2, pcx, "deleted")


def _delete_vpc(ec2, vpc_id: str) -> None:
    """Delete the VPC, waiting out a peering that is still releasing it."""
    pause = 2.0
    for attempt in range(8):
        try:
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AcceptVpcPeeringConnection sent without VpcPeeringConnectionId is refused MissingParameter;
    the pending request is not accepted, and the same accept naming the peering activates it.
    """
    ec2 = ctx.client("ec2")
    unchecked = ctx.client("ec2", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-pcx-")

    requester = ec2.create_vpc(CidrBlock=_REQUESTER_CIDR,
                               TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=requester: _delete_vpc(ec2, v), "InvalidVpcID.NotFound"))
    accepter = ec2.create_vpc(CidrBlock=_ACCEPTER_CIDR,
                              TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=accepter: _delete_vpc(ec2, v), "InvalidVpcID.NotFound"))
    for vpc_id in (requester, accepter):
        assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VPC id has an unexpected shape: {vpc_id!r}"

    pcx = ec2.create_vpc_peering_connection(
        VpcId=requester, PeerVpcId=accepter,
        TagSpecifications=_tagged("vpc-peering-connection", name),
    )["VpcPeeringConnection"]["VpcPeeringConnectionId"]
    ctx.on_cleanup(_teardown(lambda p=pcx: _delete_peering(ec2, p),
                             "InvalidVpcPeeringConnectionID.NotFound"))
    assert re.fullmatch(r"pcx-[0-9a-f]{8,17}", pcx), f"peering id has an unexpected shape: {pcx!r}"
    _await_status(ec2, pcx, "pending-acceptance")

    got = _refusal(lambda: unchecked.accept_vpc_peering_connection())
    assert got == ("MissingParameter",
                   "The request must contain the parameter vpcPeeringConnectionId"), (
        f"an accept naming no peering answered {got!r}"
    )

    held = _peering_status(ec2, pcx)
    assert held == "pending-acceptance", (
        f"after the refused accept the peering is {held!r}, expected 'pending-acceptance'"
    )

    accepted = ec2.accept_vpc_peering_connection(VpcPeeringConnectionId=pcx)["VpcPeeringConnection"]
    assert accepted["VpcPeeringConnectionId"] == pcx, (
        f"the accept answered for {accepted['VpcPeeringConnectionId']!r}, not the peering it named"
    )
    _await_status(ec2, pcx, "active")

    final = ec2.describe_vpc_peering_connections(VpcPeeringConnectionIds=[pcx])["VpcPeeringConnections"][0]
    sides = (final["RequesterVpcInfo"]["VpcId"], final["AccepterVpcInfo"]["VpcId"])
    assert sides == (requester, accepter), (
        f"the active peering joins {sides!r}, expected the requester then the accepter VPC"
    )
    assert final["AccepterVpcInfo"].get("CidrBlock") == _ACCEPTER_CIDR, (
        f"the accepter side reports CIDR {final['AccepterVpcInfo'].get('CidrBlock')!r}, "
        f"expected {_ACCEPTER_CIDR!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
