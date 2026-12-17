"""ipam-pool-in-private-scope-reaches-create-complete."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipam-pool-in-private-scope-reaches-create-complete"
GROUP = "ipam-pools"
SERVICES = ["ec2"]


def _poll(read, done, what, limit_s=300.0):
    """Repeat ``read`` until ``done`` accepts its value; raise with the last value on timeout."""
    end = time.monotonic() + limit_s
    seen = None
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"{what} not observed within {limit_s:.0f} s; last read {seen!r}")
        time.sleep(2)


def _make_ipam(ctx, ec2, label):
    """CreateIpam, retrying while the Region's one IPAM slot is still held by a deleting IPAM."""
    pause = 2.0
    for attempt in range(8):
        try:
            return ec2.create_ipam(
                Description=label,
                OperatingRegions=[{"RegionName": ctx.region}],
                TagSpecifications=[{"ResourceType": "ipam", "Tags": [{"Key": "sim2real", "Value": label}]}],
            )["Ipam"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceLimitExceeded" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
    raise AssertionError("unreachable")


def _read_ipam(ec2, ipam_id):
    try:
        rows = ec2.describe_ipams(IpamIds=[ipam_id])["Ipams"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidIpamId.NotFound":
            return None
        raise
    return rows[0] if rows else None


def _read_pool(ec2, pool_id):
    try:
        rows = ec2.describe_ipam_pools(IpamPoolIds=[pool_id])["IpamPools"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidIpamPoolId.NotFound":
            return None
        raise
    return rows[0] if rows else None


def _remove_ipam(ec2, ipam_id):
    """Delete the IPAM and everything in it, then wait until it has left the Region."""
    try:
        ec2.delete_ipam(IpamId=ipam_id, Cascade=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidIpamId.NotFound":
            raise
    _poll(lambda: _read_ipam(ec2, ipam_id), lambda i: i is None or i["State"] == "delete-complete", "IPAM gone")


def _remove_pool(ec2, pool_id):
    try:
        ec2.delete_ipam_pool(IpamPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidIpamPoolId.NotFound":
            raise


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control", "resource:account-singleton:ec2-ipam")
def run(ctx) -> None:
    """A pool created in an IPAM's default private scope is reported by DescribeIpamPools with State
    create-complete once available, carrying that scope's ARN and type, its locale and family.

    Reference: https://docs.aws.amazon.com/vpc/latest/ipam/getting-started-with-ipam-using-the-aws-cli.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ipam-poolstate-")

    ipam_id = _make_ipam(ctx, ec2, label)["IpamId"]
    ctx.on_cleanup(lambda iid=ipam_id: _remove_ipam(ec2, iid))
    assert re.fullmatch(r"ipam-[0-9a-f]{17}", ipam_id), f"IpamId has an unexpected form: {ipam_id!r}"
    ipam = _poll(
        lambda: _read_ipam(ec2, ipam_id),
        lambda i: i is not None and i["State"] == "create-complete",
        "IPAM create-complete",
    )
    scope_id = ipam["PrivateDefaultScopeId"]
    assert re.fullmatch(r"ipam-scope-[0-9a-f]{17}", scope_id), (
        f"PrivateDefaultScopeId has an unexpected form: {scope_id!r}"
    )
    scope =ec2.describe_ipam_scopes(IpamScopeIds=[scope_id])["IpamScopes"][0]

    started = ec2.create_ipam_pool(
        IpamScopeId=scope_id,
        AddressFamily="ipv4",
        Locale=ctx.region,
        Description=label,
        TagSpecifications=[{"ResourceType": "ipam-pool", "Tags": [{"Key": "sim2real", "Value": label}]}],
    )["IpamPool"]
    pool_id = started["IpamPoolId"]
    ctx.on_cleanup(lambda pid=pool_id: _remove_pool(ec2, pid))
    assert re.fullmatch(r"ipam-pool-[0-9a-f]{17}", pool_id), f"IpamPoolId has an unexpected form: {pool_id!r}"
    assert started["State"] in ("create-in-progress", "create-complete"), (
        f"CreateIpamPool answered State {started['State']!r}"
    )

    pool = _poll(
        lambda: _read_pool(ec2, pool_id),
        lambda p: p is not None and p["State"] == "create-complete",
        "pool create-complete",
    )
    assert pool["IpamScopeArn"] == scope["IpamScopeArn"], (
        f"pool scope ARN {pool['IpamScopeArn']!r} is not the private default scope's {scope['IpamScopeArn']!r}"
    )
    assert pool["IpamScopeType"] == "private", f"pool IpamScopeType is {pool['IpamScopeType']!r}"
    assert pool["IpamArn"] == ipam["IpamArn"], f"pool IpamArn is {pool['IpamArn']!r}, not {ipam['IpamArn']!r}"
    assert (pool["AddressFamily"], pool["Locale"]) == ("ipv4", ctx.region), (
        f"pool family and locale are {(pool['AddressFamily'], pool['Locale'])!r}"
    )
    assert pool["PoolDepth"] == 1, f"a top-level pool reports PoolDepth {pool['PoolDepth']!r}"

    # The same pool is found by its scope, the way a customer lists a scope's pools.
    by_scope = [
        p["IpamPoolId"]
        for page in ec2.get_paginator("describe_ipam_pools").paginate(
            Filters=[{"Name": "ipam-scope-id", "Values": [scope_id]}]
        )
        for p in page["IpamPools"]
    ]
    assert pool_id in by_scope, f"filtering by the private scope listed {by_scope!r}, not the new pool"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
