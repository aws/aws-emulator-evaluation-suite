"""ec2mr-xrg-cross-region-peering-is-one-connection-seen-from-both-regions."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-xrg-cross-region-peering-is-one-connection-seen-from-both-regions"
GROUP = "cross-region-connectivity"
SERVICES = ["ec2"]

# region-pinned: two of the scenario's Regions; an inter-Region peering is undefined over one, and
# each side names the other's Region by value.
_HOME = "us-east-1"
_PEER = "us-west-2"
_HOME_CIDR = "10.81.0.0/16"
_PEER_CIDR = "10.82.0.0/16"


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")


def run(ctx) -> None:
    """An inter-Region peering is one pcx id that both Regions describe with the same requester and
    accepter Region, VPC and CIDR, and that moves through pending-acceptance, active and deleted in
    both; the requester VPC itself stays InvalidVpcID.NotFound in the accepter Region.
    """
    tok = ctx.unique_name("sim2real-ec2mr-xrg-pcx-")
    vpc = {_HOME: _vpc(ctx, _ec2(ctx, _HOME), _HOME_CIDR, tok),
           _PEER: _vpc(ctx, _ec2(ctx, _PEER), _PEER_CIDR, tok)}

    created = _ec2(ctx, _HOME).create_vpc_peering_connection(
        VpcId=vpc[_HOME], PeerVpcId=vpc[_PEER], PeerRegion=_PEER,
        TagSpecifications=[{"ResourceType": "vpc-peering-connection", "Tags": _tags(tok)}],
    )["VpcPeeringConnection"]
    pcx = created["VpcPeeringConnectionId"]
    ctx.on_cleanup(lambda: _drop_pcx(_ec2(ctx, _HOME), pcx))

    for region in (_HOME, _PEER):
        seen = _wait_status(ctx, _ec2(ctx, region), pcx, "pending-acceptance", region)
        _assert_sides(ctx, seen, vpc, region, accepted=False)

    accepted = _ec2(ctx, _PEER).accept_vpc_peering_connection(
        VpcPeeringConnectionId=pcx)["VpcPeeringConnection"]
    assert accepted["VpcPeeringConnectionId"] == pcx, f"AcceptVpcPeeringConnection: {accepted!r}"
    for region in (_HOME, _PEER):
        seen = _wait_status(ctx, _ec2(ctx, region), pcx, "active", region)
        _assert_sides(ctx, seen, vpc, region, accepted=True)

    # Each Region finds the connection by the other Region's VPC id, which it cannot itself resolve.
    by_requester = _ec2(ctx, _PEER).describe_vpc_peering_connections(Filters=[
        {"Name": "requester-vpc-info.vpc-id", "Values": [vpc[_HOME]]}])["VpcPeeringConnections"]
    assert [p["VpcPeeringConnectionId"] for p in by_requester] == [pcx], (
        f"the accepter Region's requester-vpc-info.vpc-id filter returned {by_requester!r}"
    )
    by_accepter = _ec2(ctx, _HOME).describe_vpc_peering_connections(Filters=[
        {"Name": "accepter-vpc-info.vpc-id", "Values": [vpc[_PEER]]}])["VpcPeeringConnections"]
    assert [p["VpcPeeringConnectionId"] for p in by_accepter] == [pcx], (
        f"the requester Region's accepter-vpc-info.vpc-id filter returned {by_accepter!r}"
    )
    own = _ec2(ctx, _HOME).describe_vpcs(VpcIds=[vpc[_HOME]])["Vpcs"]
    assert [v["VpcId"] for v in own] == [vpc[_HOME]], f"the requester VPC at home: {own!r}"
    code, message = _error(lambda: _ec2(ctx, _PEER).describe_vpcs(VpcIds=[vpc[_HOME]]))
    assert (code, message) == (
        "InvalidVpcID.NotFound", f"The vpc ID '{vpc[_HOME]}' does not exist"), (
        f"DescribeVpcs for the requester VPC through the accepter Region returned "
        f"{(code, message)!r}"
    )

    deleted = _ec2(ctx, _HOME).delete_vpc_peering_connection(VpcPeeringConnectionId=pcx)
    assert deleted["Return"] is True, f"DeleteVpcPeeringConnection returned {deleted!r}"
    for region in (_HOME, _PEER):
        _wait_status(ctx, _ec2(ctx, region), pcx, "deleted", region)


def _ec2(ctx, region: str):
    """The EC2 client for one named Region."""
    return ctx.client("ec2", region=region)


def _assert_sides(ctx, seen: dict, vpc: dict, region: str, *, accepted: bool) -> None:
    """Both sides of the connection, as one Region describes it, by value."""
    req, acc = seen["RequesterVpcInfo"], seen["AccepterVpcInfo"]
    got = (req["VpcId"], req["Region"], req["OwnerId"], req["CidrBlock"],
           acc["VpcId"], acc["Region"], acc["OwnerId"])
    want = (vpc[_HOME], _HOME, ctx.account, _HOME_CIDR, vpc[_PEER], _PEER, ctx.account)
    assert got == want, (
        f"{region} describes the peering's (requester vpc, Region, owner, cidr, accepter vpc, "
        f"Region, owner) as {got!r}, expected {want!r}"
    )
    if accepted:
        assert acc["CidrBlock"] == _PEER_CIDR, (
            f"{region} describes the active peering's accepter CIDR as {acc.get('CidrBlock')!r}"
        )


def _describe(ec2, pcx: str) -> dict | None:
    """The connection by id, or None while this Region does not list it yet."""
    try:
        found = ec2.describe_vpc_peering_connections(
            VpcPeeringConnectionIds=[pcx])["VpcPeeringConnections"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcPeeringConnectionID.NotFound":
            return None
        raise
    return found[0] if found else None


def _wait_status(ctx, ec2, pcx: str, want: str, region: str) -> dict:
    return _poll(ctx, lambda: _describe(ec2, pcx),
                 lambda p: p is not None and p["Status"]["Code"] == want, cap_s=180.0,
                 what=f"peering {pcx} reads {want!r} in {region}")


def _drop_pcx(ec2, pcx: str) -> None:
    """Delete the connection unless it is already deleting or final; raises on any other error."""
    seen = _describe(ec2, pcx)
    if seen is None or seen["Status"]["Code"] in (
            "deleting", "deleted", "rejected", "failed", "expired"):
        return
    try:
        ec2.delete_vpc_peering_connection(VpcPeeringConnectionId=pcx)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcPeeringConnectionID.NotFound":
            raise


def _tags(tok: str) -> list[dict]:
    return [{"Key": "Name", "Value": tok}, {"Key": "sim2real", "Value": CHECK}]


def _budget_s(ctx, cap_s: float) -> float:
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(ctx, probe, predicate, *, cap_s: float, interval_s: float = 3.0, what: str):
    """Poll probe() until predicate(result) holds; raises on timeout, never returns stale data."""
    timeout_s = _budget_s(ctx, cap_s)
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            left = ctx.time_left()
            if left is not None and left <= 6.0:
                raise TimeoutError(f"{what}: the run budget ended first; not graded")
            raise AssertionError(f"{what} not met within {timeout_s:.0f}s. Last result: {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises when the call succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded; real AWS rejects it. It returned {result!r}")


def _vpc(ctx, ec2, cidr: str, tok: str) -> str:
    """A tagged VPC, its delete registered straight after the create."""
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _tags(tok)}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_retrying(lambda: ec2.delete_vpc(VpcId=vpc),
                                            "InvalidVpcID.NotFound", f"vpc {vpc}"))
    _poll(ctx, lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"],
          lambda s: s == "available", cap_s=120.0, what=f"vpc {vpc} available")
    return vpc


def _delete_retrying(delete, not_found: str, what: str, *, cap_s: float = 300.0) -> None:
    """Delete, retrying DependencyViolation while a dependent drains; raises on anything else.

    A teardown runs after the check's budget, so its deadline is its own.
    """
    deadline = time.monotonic() + cap_s
    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
        time.sleep(5.0)

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
