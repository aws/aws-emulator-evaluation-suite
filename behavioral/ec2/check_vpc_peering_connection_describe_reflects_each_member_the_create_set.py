"""vpc-peering-connection-describe-reflects-each-member-the-create-set."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-peering-connection-describe-reflects-each-member-the-create-set"
GROUP = "relation"
SERVICES = ["ec2"]

_REQUESTER_CIDR = "10.71.0.0/16"
_ACCEPTER_CIDR = "10.72.0.0/16"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _vpc(ctx, ec2, cidr: str, label: str) -> str:
    vpc_id = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": ctx.unique_name(f"sim2real-pcx-{label}-")},
            {"Key": "sim2real", "Value": CHECK},
        ]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    return vpc_id


def _read(ec2, pcx_id: str, settled, budget_s: float) -> dict:
    """Describe the connection by id until ``settled(conn)`` holds; return that read."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            conns = ec2.describe_vpc_peering_connections(VpcPeeringConnectionIds=[pcx_id])[
                "VpcPeeringConnections"
            ]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidVpcPeeringConnectionID.NotFound":
                raise
            conns = []
        if conns:
            last = conns[0]
            if settled(last):
                return last
        if time.monotonic() > deadline:
            raise AssertionError(f"peering connection never settled; last read {last!r}")
        time.sleep(2)


def _delete_unless_deleted(ec2, pcx_id: str) -> None:
    """Delete the connection unless a read already shows it deleted."""
    conns = ec2.describe_vpc_peering_connections(VpcPeeringConnectionIds=[pcx_id])[
        "VpcPeeringConnections"
    ]
    if conns and conns[0]["Status"]["Code"] == "deleted":
        return
    ec2.delete_vpc_peering_connection(VpcPeeringConnectionId=pcx_id)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _filtered_ids(ec2, name: str, value: str) -> set:
    ids = set()
    for page in ec2.get_paginator("describe_vpc_peering_connections").paginate(
        Filters=[{"Name": name, "Values": [value]}]
    ):
        ids.update(c["VpcPeeringConnectionId"] for c in page["VpcPeeringConnections"])
    return ids


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeVpcPeeringConnections returns each member CreateVpcPeeringConnection set: requester
    and accepter VPC, owner and Region, the requester CIDR and tags, under both VPC filters; once
    deleted, the connection refuses acceptance.

    Reference: https://docs.aws.amazon.com/vpc/latest/peering/create-vpc-peering-connection.html
    """
    ec2 = ctx.client("ec2")
    requester = _vpc(ctx, ec2, _REQUESTER_CIDR, "req")
    accepter = _vpc(ctx, ec2, _ACCEPTER_CIDR, "acc")
    label = ctx.unique_name("sim2real-pcx-")

    created = ec2.create_vpc_peering_connection(
        VpcId=requester,
        PeerVpcId=accepter,
        PeerOwnerId=ctx.account,
        PeerRegion=ctx.region,
        TagSpecifications=[{"ResourceType": "vpc-peering-connection", "Tags": [
            {"Key": "Name", "Value": label},
            {"Key": "sim2real", "Value": CHECK},
        ]}],
    )["VpcPeeringConnection"]
    pcx_id = created["VpcPeeringConnectionId"]
    ctx.on_cleanup(_teardown(lambda: _delete_unless_deleted(ec2, pcx_id),
                             "InvalidVpcPeeringConnectionID.NotFound"))
    assert pcx_id.startswith("pcx-"), f"the create returned an id of shape {pcx_id[:4]!r}"

    left = ctx.time_left()
    left = 900.0 if left is None else left
    budget = max(10.0, min(180.0, left - 120.0))
    conn = _read(ec2, pcx_id, lambda c: c["Status"]["Code"] != "initiating-request", budget)

    req, acc = conn["RequesterVpcInfo"], conn["AccepterVpcInfo"]
    assert conn["Status"]["Code"] == "pending-acceptance", (
        f"a same-account request between non-overlapping VPCs settled at {conn['Status']!r}"
    )
    assert req["VpcId"] == requester, "the requester VPC read back is not the VpcId the create set"
    assert acc["VpcId"] == accepter, "the accepter VPC read back is not the PeerVpcId the create set"
    assert req["OwnerId"] == ctx.account and acc["OwnerId"] == ctx.account, (
        "the requester or accepter owner read back is not the caller's account "
        f"(requester match={req['OwnerId'] == ctx.account!r}, "
        f"accepter match={acc['OwnerId'] == ctx.account!r})"
    )
    assert req["Region"] == ctx.region and acc["Region"] == ctx.region, (
        f"regions read back {req['Region']!r}/{acc['Region']!r}, expected {ctx.region!r}"
    )
    assert req["CidrBlock"] == _REQUESTER_CIDR, (
        f"requester CIDR read back {req.get('CidrBlock')!r}, expected {_REQUESTER_CIDR!r}"
    )
    got_tags = {t["Key"]: t["Value"] for t in conn.get("Tags", [])}
    assert got_tags.get("Name") == label and got_tags.get("sim2real") == CHECK, (
        f"tags read back {sorted(got_tags)!r} do not carry the values the create set"
    )

    by_requester = _filtered_ids(ec2, "requester-vpc-info.vpc-id", requester)
    by_accepter = _filtered_ids(ec2, "accepter-vpc-info.vpc-id", accepter)
    assert by_requester == {pcx_id}, (
        f"filtering on the requester VPC found {len(by_requester)} connections; expected this one"
    )
    assert by_accepter == {pcx_id}, (
        f"filtering on the accepter VPC found {len(by_accepter)} connections; expected this one"
    )

    ec2.delete_vpc_peering_connection(VpcPeeringConnectionId=pcx_id)
    gone = _read(ec2, pcx_id, lambda c: c["Status"]["Code"] == "deleted", budget)
    assert gone["RequesterVpcInfo"]["VpcId"] == requester, (
        "the deleted connection no longer names the requester VPC it was created with"
    )
    got = _refusal(lambda: ec2.accept_vpc_peering_connection(VpcPeeringConnectionId=pcx_id))
    want = ("InvalidStateTransition",
            f"Invalid state transition for {pcx_id}, attempted to transition from deleted to "
            "provisioning")
    assert got == want, f"accepting the deleted connection answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
