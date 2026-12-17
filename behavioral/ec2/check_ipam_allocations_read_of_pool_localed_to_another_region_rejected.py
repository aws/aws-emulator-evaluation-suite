"""ipam-allocations-read-of-pool-localed-to-another-region-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipam-allocations-read-of-pool-localed-to-another-region-rejected"
GROUP = "ipam-locale-scope"
SERVICES = ["ec2"]

_ROOT_CIDR = "10.160.0.0/12"
_LOCAL_CIDR = "10.160.0.0/16"
_REMOTE_CIDR = "10.161.0.0/16"
#: A deleting IPAM still holds the Region's IPAM slot, so a new create is refused until it is gone.
_SLOT_WAIT_S = 480.0
_SETTLE_S = 240.0
_GONE_S = 420.0


def _until(read, ok, *, limit_s: float, what: str, every_s: float = 2.0):
    """Read until ``ok(value)``; raise with the last value once ``limit_s`` has passed."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: not reached in {limit_s}s, last read {value!r}")
        time.sleep(every_s)


def _find_ipam(ec2, ipam_id: str):
    try:
        rows = ec2.describe_ipams(IpamIds=[ipam_id])["Ipams"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidIpamId.NotFound":
            return None
        raise
    return rows[0] if rows else None


def _pool_ready(ec2, pool_id: str) -> dict:
    pool = _until(lambda: ec2.describe_ipam_pools(IpamPoolIds=[pool_id])["IpamPools"][0],
                  lambda p: "in-progress" not in p["State"], limit_s=_SETTLE_S,
                  what=f"pool {pool_id} settling")
    assert pool["State"] == "create-complete", f"pool {pool_id} ended {pool['State']!r}"
    return pool


def _cidrs(ec2, pool_id: str) -> dict:
    out, token = {}, None
    while True:
        page = ec2.get_ipam_pool_cidrs(IpamPoolId=pool_id, **({"NextToken": token} if token else {}))
        out.update({c["Cidr"]: c["State"] for c in page.get("IpamPoolCidrs", [])})
        token = page.get("NextToken")
        if not token:
            return out


def _provision(ec2, pool_id: str, cidr: str) -> None:
    ec2.provision_ipam_pool_cidr(IpamPoolId=pool_id, Cidr=cidr)
    seen = _until(lambda: _cidrs(ec2, pool_id).get(cidr),
                  lambda s: s is not None and not s.startswith("pending-"),
                  limit_s=_SETTLE_S, what=f"{cidr} provisioning into {pool_id}")
    assert seen == "provisioned", f"{cidr} in pool {pool_id} ended {seen!r}"


def _open_ipam(ctx, ec2, label: str, regions: list[str]) -> dict:
    """CreateIpam, retrying only the slot refusal a still-deleting IPAM causes."""
    left = ctx.time_left()
    stop = time.monotonic() + (_SLOT_WAIT_S if left is None else max(5.0, min(_SLOT_WAIT_S, left - 300)))
    while True:
        try:
            return ec2.create_ipam(
                Description=label, Tier="advanced",
                OperatingRegions=[{"RegionName": r} for r in regions],
                TagSpecifications=[{"ResourceType": "ipam", "Tags": [
                    {"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}],
            )["Ipam"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceLimitExceeded" or time.monotonic() > stop:
                raise
            time.sleep(2)


def _close_ipam(ec2, ipam_id: str) -> None:
    """Cascade-delete the IPAM with its scopes and pools, and wait until it no longer reads."""
    try:
        ec2.delete_ipam(IpamId=ipam_id, Cascade=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidIpamId.NotFound":
            raise
    _until(lambda: _find_ipam(ec2, ipam_id), lambda i: i is None, limit_s=_GONE_S, every_s=5.0,
           what="IPAM deletion")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:ec2-ipam")
def run(ctx) -> None:
    """Allocations of a pool localed to another operating Region are not readable from this Region
    (UnsupportedOperation), though the same pool's CIDRs are; a sibling pool localed here lists its
    allocations, so the refusal follows the pool's locale alone.
    """
    ec2 = ctx.client("ec2")
    regions = sorted(r["RegionName"] for r in ec2.describe_regions(AllRegions=False)["Regions"])
    remote = next((r for r in regions if r != ctx.region), None)
    assert remote, f"DescribeRegions listed no Region besides {ctx.region}: {regions!r}"
    label = ctx.unique_name("sim2real-ipam-rd-")

    ipam = _open_ipam(ctx, ec2, label, [ctx.region, remote])
    ipam_id = ipam["IpamId"]
    ctx.on_cleanup(lambda: _close_ipam(ec2, ipam_id))
    assert re.fullmatch(r"ipam-[0-9a-f]{17}", ipam_id), f"IpamId {ipam_id!r}"
    ipam = _until(lambda: _find_ipam(ec2, ipam_id),
                  lambda i: i is not None and i["State"] != "create-in-progress",
                  limit_s=_SETTLE_S, what="IPAM creation")
    assert ipam["State"] == "create-complete", f"IPAM ended {ipam['State']!r}"
    scope = ipam["PrivateDefaultScopeId"]
    assert re.fullmatch(r"ipam-scope-[0-9a-f]{17}", scope), f"PrivateDefaultScopeId {scope!r}"

    root = ec2.create_ipam_pool(IpamScopeId=scope, AddressFamily="ipv4", Description=label)
    root_id = root["IpamPool"]["IpamPoolId"]
    assert re.fullmatch(r"ipam-pool-[0-9a-f]{17}", root_id), f"source IpamPoolId {root_id!r}"
    _pool_ready(ec2, root_id)
    _provision(ec2, root_id, _ROOT_CIDR)

    pools = {}
    for locale, cidr in ((ctx.region, _LOCAL_CIDR), (remote, _REMOTE_CIDR)):
        made = ec2.create_ipam_pool(IpamScopeId=scope, SourceIpamPoolId=root_id, Locale=locale,
                                    AddressFamily="ipv4", Description=f"{label}-{locale}")
        pid = made["IpamPool"]["IpamPoolId"]
        assert re.fullmatch(r"ipam-pool-[0-9a-f]{17}", pid), f"IpamPoolId {pid!r}"
        assert pid != root_id and pid not in pools.values(), f"pool id {pid!r} was returned before"
        got_locale = _pool_ready(ec2, pid).get("Locale")
        assert got_locale == locale, f"pool {pid} reads locale {got_locale!r}, sent {locale!r}"
        _provision(ec2, pid, cidr)
        pools[locale] = pid
    local_id, remote_id = pools[ctx.region], pools[remote]

    local_rows = ec2.get_ipam_pool_allocations(IpamPoolId=local_id)["IpamPoolAllocations"]
    assert local_rows == [], f"the unused local pool lists allocations {local_rows!r}"
    remote_cidrs = _cidrs(ec2, remote_id)
    assert remote_cidrs == {_REMOTE_CIDR: "provisioned"}, (
        f"the remote pool's CIDRs read {remote_cidrs!r} from {ctx.region}"
    )

    try:
        rows = ec2.get_ipam_pool_allocations(IpamPoolId=remote_id)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"allocations of a pool localed to {remote} were read here: {rows!r}")
    expected = ("UnsupportedOperation",
                f"The operation GetIpamPoolAllocations is not supported for pool {remote_id} "
                f"in {ctx.region} region.")
    assert got == expected, f"GetIpamPoolAllocations on the remote pool gave {got!r}, expected {expected!r}"

    want = sorted([local_id, remote_id])

    def _child_pools() -> list:
        rows = ec2.get_ipam_pool_allocations(IpamPoolId=root_id)["IpamPoolAllocations"]
        return sorted(a.get("ResourceId") for a in rows if a.get("ResourceType") == "ipam-pool")

    children = _until(_child_pools, lambda c: set(want) <= set(c), limit_s=_SETTLE_S,
                      what="the source pool listing both child-pool allocations")
    assert children == want, (
        f"the source pool's ipam-pool allocations name {children!r}, expected both child pools"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
