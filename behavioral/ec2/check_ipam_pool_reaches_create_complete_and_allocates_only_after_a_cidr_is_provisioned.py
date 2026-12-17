"""ipam-pool-reaches-create-complete-and-allocates-only-after-a-cidr-is-provisioned."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipam-pool-reaches-create-complete-and-allocates-only-after-a-cidr-is-provisioned"
GROUP = "ipam"
SERVICES = ["ec2"]

_POOL_CIDR = "10.42.0.0/24"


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


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _wait_for(ctx, read, done, what: str, cap_s: float = 300.0):
    """Poll ``read()`` every 2 s until ``done(value)``, within the time the check has left."""
    left = ctx.time_left()
    budget = cap_s if left is None else min(cap_s, max(left - 60.0, 10.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget:.0f} s; last read {value!r}")
        time.sleep(2)


def _create_ipam(ctx, ec2, tag_spec):
    """CreateIpam, waiting out only the one-per-Region refusal while an earlier IPAM deletes."""
    left = ctx.time_left()
    budget = 300.0 if left is None else min(300.0, max(left - 300.0, 10.0))
    deadline = time.monotonic() + budget
    while True:
        try:
            return ec2.create_ipam(
                Tier="advanced",
                OperatingRegions=[{"RegionName": ctx.region}],
                TagSpecifications=tag_spec("ipam"),
            )["Ipam"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceLimitExceeded":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"no IPAM could be created within {budget:.0f} s: "
                    f"{exc.response['Error'].get('Message')!r}"
                ) from exc
            time.sleep(2)


def _ipam_state(ec2, ipam_id):
    try:
        found = ec2.describe_ipams(IpamIds=[ipam_id])["Ipams"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidIpamId.NotFound":
            return "gone"
        raise
    return found[0]["State"] if found else "gone"


def _delete_ipam(ctx, ec2, ipam_id):
    """DeleteIpam with Cascade, then wait until it is gone so the Region's slot is free again."""
    try:
        ec2.delete_ipam(IpamId=ipam_id, Cascade=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidIpamId.NotFound":
            raise
    _wait_for(ctx, lambda: _ipam_state(ec2, ipam_id),
              lambda s: s in ("gone", "delete-complete"), f"IPAM {ipam_id} deleted", cap_s=240.0)


def _pool_cidr_state(ec2, pool_id, cidr):
    for c in ec2.get_ipam_pool_cidrs(IpamPoolId=pool_id)["IpamPoolCidrs"]:
        if c["Cidr"] == cidr:
            return c["State"]
    return None


def _allocations(ec2, pool_id):
    out = []
    for page in ec2.get_paginator("get_ipam_pool_allocations").paginate(IpamPoolId=pool_id):
        out.extend(page["IpamPoolAllocations"])
    return out


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control",
      "resource:account-singleton:ec2-ipam")
def run(ctx) -> None:
    """A new pool in the private scope reports create-complete and IpamScopeType private, refuses
    an allocation while it holds no CIDR, and once one is provisioned makes a manual allocation
    inside it that GetIpamPoolAllocations lists with ResourceType custom.

    Reference: https://docs.aws.amazon.com/vpc/latest/ipam/create-reg-ipam.html
    Reference: https://docs.aws.amazon.com/vpc/latest/ipam/allocate-cidrs-ipam.html
    Reference: https://docs.aws.amazon.com/vpc/latest/ipam/manually-allocate-ipam.html
    """
    ec2 = ctx.client("ec2")

    def tag_spec(resource_type):
        return [{"ResourceType": resource_type, "Tags": [
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-ipam-")},
        ]}]

    ipam = _create_ipam(ctx, ec2, tag_spec)
    ipam_id = ipam["IpamId"]
    ctx.on_cleanup(lambda i=ipam_id: _delete_ipam(ctx, ec2, i))
    ipam = _wait_for(ctx, lambda: ec2.describe_ipams(IpamIds=[ipam_id])["Ipams"][0],
                     lambda i: i["State"] == "create-complete", "IPAM create-complete")
    scope_id = ipam["PrivateDefaultScopeId"]

    pool = ec2.create_ipam_pool(
        IpamScopeId=scope_id, AddressFamily="ipv4", Locale=ctx.region,
        Description="sim2real pool", TagSpecifications=tag_spec("ipam-pool"),
    )["IpamPool"]
    pool_id = pool["IpamPoolId"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: ec2.delete_ipam_pool(IpamPoolId=p, Cascade=True),
                             "InvalidIpamPoolId.NotFound"))
    assert pool["State"] in ("create-in-progress", "create-complete"), (
        f"CreateIpamPool answered State {pool['State']!r}"
    )

    described = _wait_for(
        ctx, lambda: ec2.describe_ipam_pools(IpamPoolIds=[pool_id])["IpamPools"][0],
        lambda p: p["State"] == "create-complete", "pool create-complete")
    scope_arn = ec2.describe_ipam_scopes(IpamScopeIds=[scope_id])["IpamScopes"][0]["IpamScopeArn"]
    shape = (described["IpamScopeArn"] == scope_arn, described["IpamScopeType"],
             described["AddressFamily"], described["Locale"])
    assert shape == (True, "private", "ipv4", ctx.region), (
        f"the pool reads (in own scope, scope type, family, locale) {shape!r}"
    )
    assert ec2.get_ipam_pool_cidrs(IpamPoolId=pool_id)["IpamPoolCidrs"] == [], (
        "a pool created without a CIDR already lists provisioned CIDRs"
    )

    code, msg = _refusal(
        lambda: ec2.allocate_ipam_pool_cidr(IpamPoolId=pool_id, NetmaskLength=28))
    assert code == "InvalidParameterValue", (
        f"allocating from a pool with no CIDR was refused with code {code!r}"
    )
    want_msg = f"The pool {pool_id} does not have any pool cidrs provisioned."
    assert msg == want_msg, (
        f"allocating from a pool with no CIDR was refused with {msg!r}, expected {want_msg!r}"
    )
    assert _allocations(ec2, pool_id) == [], "the refused allocation left an allocation behind"

    ec2.provision_ipam_pool_cidr(IpamPoolId=pool_id, Cidr=_POOL_CIDR)
    _wait_for(ctx, lambda: _pool_cidr_state(ec2, pool_id, _POOL_CIDR),
              lambda s: s == "provisioned", f"{_POOL_CIDR} provisioned")

    made = ec2.allocate_ipam_pool_cidr(IpamPoolId=pool_id, NetmaskLength=28)["IpamPoolAllocation"]
    alloc_id = made["IpamPoolAllocationId"]
    ctx.on_cleanup(_teardown(
        lambda a=alloc_id, c=made["Cidr"]: ec2.release_ipam_pool_allocation(
            IpamPoolId=pool_id, IpamPoolAllocationId=a, Cidr=c),
        "InvalidIpamPoolAllocationId.NotFound", "InvalidIpamPoolId.NotFound"))
    net = ipaddress.ip_network(made["Cidr"])
    assert net.prefixlen == 28 and net.subnet_of(ipaddress.ip_network(_POOL_CIDR)), (
        f"the allocation {made['Cidr']!r} is not a /28 inside {_POOL_CIDR}"
    )
    listed = _wait_for(ctx, lambda: _allocations(ec2, pool_id),
                       lambda a: any(x["IpamPoolAllocationId"] == alloc_id for x in a),
                       "allocation listed")
    mine = [x for x in listed if x["IpamPoolAllocationId"] == alloc_id][0]
    assert (mine["Cidr"], mine["ResourceType"]) == (made["Cidr"], "custom"), (
        f"GetIpamPoolAllocations lists {(mine['Cidr'], mine['ResourceType'])!r}, expected "
        f"{(made['Cidr'], 'custom')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
