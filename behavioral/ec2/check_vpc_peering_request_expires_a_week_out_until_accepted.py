"""vpc-peering-request-expires-a-week-out-until-accepted."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-peering-request-expires-a-week-out-until-accepted"
GROUP = "vpc-peering"
SERVICES = ["ec2"]

# The unaccepted-request expiry is a fixed, non-adjustable 168 hours.
_EXPIRY = datetime.timedelta(hours=168)
_SLACK = datetime.timedelta(minutes=5)
# The status an accept may answer with before the connection settles active.
_STARTED = frozenset({"provisioning", "active"})


def _shaped(value, pattern: str, what: str) -> None:
    """Raise unless ``value`` matches the documented id ``pattern`` in full."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} has an unexpected form: {value!r}"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, *, budget_s: float, what: str):
    """Call ``read()`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 5.0)


def _peering(ec2, pcx_id: str) -> dict:
    found = ec2.describe_vpc_peering_connections(VpcPeeringConnectionIds=[pcx_id])
    return found["VpcPeeringConnections"][0]


def _active_ids(ec2, accepter: str) -> list:
    """Ids of the active connections whose accepter is ``accepter``, read through every page."""
    pages = ec2.get_paginator("describe_vpc_peering_connections").paginate(Filters=[
        {"Name": "accepter-vpc-info.vpc-id", "Values": [accepter]},
        {"Name": "status-code", "Values": ["active"]},
    ])
    return [p["VpcPeeringConnectionId"] for page in pages for p in page["VpcPeeringConnections"]]


def _drop_peering(ec2, pcx_id: str) -> None:
    """Delete the connection unless a read already shows it deleted."""
    try:
        if _peering(ec2, pcx_id)["Status"]["Code"] == "deleted":
            return
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcPeeringConnectionID.NotFound":
            return
        raise
    ec2.delete_vpc_peering_connection(VpcPeeringConnectionId=pcx_id)
    _wait_for(lambda: _peering(ec2, pcx_id)["Status"]["Code"], lambda s: s == "deleted",
              budget_s=120, what="peering deleted")


def _vpc(ctx, ec2, cidr: str) -> str:
    vpc_id = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, r"vpc-[0-9a-f]{8,17}", "CreateVpc's VpcId")
    _wait_for(lambda: ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]["State"],
              lambda s: s == "available", budget_s=60, what=f"VPC {cidr} available")
    return vpc_id


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A pending peering request carries an expiry one week after it was requested; accepting it
    answers provisioning or active, settles active and drops the expiry from the connection.

    Reference: https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-connection-quotas.html
    Reference: https://docs.aws.amazon.com/vpc/latest/peering/accept-vpc-peering-connection.html
    """
    ec2 = ctx.client("ec2")
    requester = _vpc(ctx, ec2, "10.71.0.0/16")
    accepter = _vpc(ctx, ec2, "10.72.0.0/16")

    before = datetime.datetime.now(datetime.timezone.utc)
    pcx = ec2.create_vpc_peering_connection(
        VpcId=requester, PeerVpcId=accepter,
        TagSpecifications=[{"ResourceType": "vpc-peering-connection",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["VpcPeeringConnection"]
    after = datetime.datetime.now(datetime.timezone.utc)
    pcx_id = pcx["VpcPeeringConnectionId"]
    ctx.on_cleanup(lambda: _drop_peering(ec2, pcx_id))
    _shaped(pcx_id, r"pcx-[0-9a-f]{8,17}", "CreateVpcPeeringConnection's VpcPeeringConnectionId")

    pending = _wait_for(lambda: _peering(ec2, pcx_id),
                        lambda p: p["Status"]["Code"] == "pending-acceptance",
                        budget_s=120, what="peering pending-acceptance")
    expiry = pending.get("ExpirationTime")
    assert isinstance(expiry, datetime.datetime), (
        f"a pending-acceptance request carries ExpirationTime {expiry!r}, expected a timestamp"
    )
    earliest, latest = before + _EXPIRY - _SLACK, after + _EXPIRY + _SLACK
    assert earliest <= expiry <= latest, (
        f"the pending request expires at {expiry.isoformat()}, expected 168 h after it was "
        f"requested, between {earliest.isoformat()} and {latest.isoformat()}"
    )

    accepted = ec2.accept_vpc_peering_connection(VpcPeeringConnectionId=pcx_id)
    answered = accepted["VpcPeeringConnection"]
    assert answered["VpcPeeringConnectionId"] == pcx_id, (
        "AcceptVpcPeeringConnection answered for a different connection id"
    )
    status = answered["Status"]
    assert status["Code"] in _STARTED, f"AcceptVpcPeeringConnection answered status {status!r}"
    assert answered["AccepterVpcInfo"]["VpcId"] == accepter, (
        "the accept response names a different accepter VPC than the one peered"
    )

    active = _wait_for(lambda: _peering(ec2, pcx_id), lambda p: p["Status"]["Code"] == "active",
                       budget_s=180, what="peering active")
    assert active["Status"] == {"Code": "active", "Message": "Active"}, (
        f"the accepted connection reads {active['Status']!r}"
    )
    assert "ExpirationTime" not in active, (
        f"an active connection still carries ExpirationTime {active.get('ExpirationTime')!r}"
    )
    listed = _wait_for(lambda: _active_ids(ec2, accepter), lambda ids: ids == [pcx_id],
                       budget_s=60, what="the accepted connection under the accepter's filter")
    assert listed == [pcx_id], (
        f"filtering the accepter VPC's active connections found {len(listed)} connection(s), "
        "expected exactly the accepted one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
