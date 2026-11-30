"""ipam-round-trips-advanced-tier-and-custom-scopes-stay-private."""

from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipam-round-trips-advanced-tier-and-custom-scopes-stay-private"
GROUP = "ipam-config"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "resource:account-singleton:ec2-ipam")
def run(ctx) -> None:
    """An advanced-tier IPAM round-trips its tier and region, and every custom scope is private.

    It is born with one public and one private DEFAULT scope; ScopeCount tracks the custom scopes
    added after it, and a custom scope is always `private` however it is described.
    """
    est = _build_estate(ctx, provision_top=False)
    ec2 = ctx.client("ec2")
    ipam = ec2.describe_ipams(IpamIds=[est.ipam_id])["Ipams"][0]
    assert ipam["Tier"] == "advanced", f"Tier round-tripped as {ipam.get('Tier')!r}"
    regions = [r["RegionName"] for r in ipam["OperatingRegions"]]
    assert regions == [ctx.region], f"OperatingRegions round-tripped as {regions!r}"
    assert ipam["IpamRegion"] == ctx.region, f"IpamRegion is {ipam.get('IpamRegion')!r}"

    second = ec2.create_ipam_scope(IpamId=est.ipam_id, Description="Public IP address scope")
    second_id = second["IpamScope"]["IpamScopeId"]
    _wait_scope(ec2, second_id)

    scopes = ec2.describe_ipam_scopes(
        Filters=[{"Name": "ipam-arn", "Values": [ipam["IpamArn"]]}])["IpamScopes"]
    by_id = {s["IpamScopeId"]: s for s in scopes}
    want = {ipam["PublicDefaultScopeId"], ipam["PrivateDefaultScopeId"], est.scope_id, second_id}
    assert set(by_id) == want, f"the IPAM lists scopes {sorted(by_id)!r}, expected {sorted(want)!r}"
    assert by_id[ipam["PublicDefaultScopeId"]]["IpamScopeType"] == "public", (
        f"the public default scope is {by_id[ipam['PublicDefaultScopeId']]!r}"
    )
    defaults = sorted(s["IpamScopeType"] for s in scopes if s["IsDefault"])
    assert defaults == ["private", "public"], f"default scopes have types {defaults!r}"
    custom = {sid: (by_id[sid]["IpamScopeType"], by_id[sid]["IsDefault"], by_id[sid].get("Description"))
              for sid in (est.scope_id, second_id)}
    assert custom == {est.scope_id: ("private", False, "Private IP address scope"),
                      second_id: ("private", False, "Public IP address scope")}, (
        f"the custom scopes round-tripped as {custom!r}; a custom scope is always private"
    )
    count = ec2.describe_ipams(IpamIds=[est.ipam_id])["Ipams"][0]["ScopeCount"]
    assert count == 4, f"ScopeCount is {count!r} after two custom scopes on top of two defaults"


# ===== helpers =====
#: A cascade delete of an IPAM holding a scope, pools and a live VPC allocation takes about two
#: minutes; deleting the VPC first is slower, as its allocation outlives the VPC and the cascade
#: waits behind it. So the teardown cascades the IPAM first and deletes the VPCs after.
_IPAM_GONE_DEADLINE_S = 420.0
#: IPAMs per Region is a Service Quotas value (1 by default), so an IPAM that is still deleting
#: refuses a new one with ResourceLimitExceeded. That one refusal is retried, bounded.
_IPAM_SLOT_DEADLINE_S = 480.0
_STATE_DEADLINE_S = 240.0


class _Estate:
    """One IPAM estate: an IPAM, a custom private scope and a provisioned top pool."""

    def __init__(self, ctx) -> None:
        self.ctx = ctx
        self.ec2 = ctx.client("ec2")
        self.ipam_id = ""
        self.ipam: dict = {}
        self.scope_id = ""
        self.top_pool_id = ""
        self.vpcs: list[str] = []


def _build_estate(ctx, *, top_cidr: str = "10.0.0.0/8", provision_top: bool = True) -> _Estate:
    """Create the IPAM estate, registering ONE teardown first."""
    est = _Estate(ctx)
    ec2 = est.ec2
    name = ctx.unique_name("sim2real-scn-ipam-")
    ctx.on_cleanup(lambda: _teardown(est))
    est.ipam = _create_ipam_retrying_slot(ctx, ec2, name, ctx.region)
    est.ipam_id = est.ipam["IpamId"]
    state = _poll(lambda: _ipam_state(ec2, est.ipam_id), lambda s: s != "create-in-progress",
                  timeout_s=_STATE_DEADLINE_S, description=f"IPAM {est.ipam_id} settled")
    assert state == "create-complete", f"IPAM {est.ipam_id} settled at {state!r}"
    scope = ec2.create_ipam_scope(IpamId=est.ipam_id, Description="Private IP address scope")
    est.scope_id = scope["IpamScope"]["IpamScopeId"]
    _wait_scope(ec2, est.scope_id)
    pool = ec2.create_ipam_pool(IpamScopeId=est.scope_id, AddressFamily="ipv4",
                                Description="Private IPAM pool for VPC allocation")
    est.top_pool_id = pool["IpamPool"]["IpamPoolId"]
    _wait_pool(ec2, est.top_pool_id)
    if provision_top:
        rec = _provision(ec2, est.top_pool_id, Cidr=top_cidr)
        assert rec["State"] == "provisioned", f"top-level {top_cidr} settled at {rec!r}"
    return est


def _create_ipam_retrying_slot(ctx, ec2, name: str, region: str) -> dict:
    """CreateIpam, retrying ONLY the per-Region quota refusal while a prior IPAM finishes deleting."""
    left = ctx.time_left()
    cap = _IPAM_SLOT_DEADLINE_S if left is None else min(_IPAM_SLOT_DEADLINE_S, left)
    deadline = time.monotonic() + cap
    while True:
        try:
            return ec2.create_ipam(
                Description=name, Tier="advanced", OperatingRegions=[{"RegionName": region}],
                TagSpecifications=[{"ResourceType": "ipam",
                                    "Tags": [{"Key": "Name", "Value": name}]}],
            )["Ipam"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceLimitExceeded":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"no IPAM slot freed within {_IPAM_SLOT_DEADLINE_S}s in {region}: "
                    f"{exc.response['Error'].get('Message')!r}"
                ) from exc
            time.sleep(2)


def _teardown(est: _Estate) -> None:
    """Cascade the IPAM (VPCs still alive — the fast order), wait for it, then delete the VPCs."""
    ec2 = est.ec2
    if est.ipam_id:
        try:
            ec2.delete_ipam(IpamId=est.ipam_id, Cascade=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidIpamId.NotFound":
                raise
        _poll(lambda: _ipam_state(ec2, est.ipam_id), lambda s: s == "GONE",
              timeout_s=_IPAM_GONE_DEADLINE_S, interval_s=5.0,
              description=f"IPAM {est.ipam_id} gone")
    for vpc_id in est.vpcs:
        try:
            ec2.delete_vpc(VpcId=vpc_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
                raise


def _ipam_state(ec2, ipam_id: str) -> str:
    try:
        found = ec2.describe_ipams(IpamIds=[ipam_id])["Ipams"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidIpamId.NotFound":
            return "GONE"
        raise
    return found[0]["State"] if found else "GONE"


def _wait_scope(ec2, scope_id: str) -> dict:
    scope = _poll(lambda: ec2.describe_ipam_scopes(IpamScopeIds=[scope_id])["IpamScopes"][0],
                  lambda s: s["State"] != "create-in-progress",
                  timeout_s=_STATE_DEADLINE_S, description=f"scope {scope_id} settled")
    assert scope["State"] == "create-complete", f"scope {scope_id} settled at {scope!r}"
    return scope


def _wait_pool(ec2, pool_id: str) -> dict:
    pool = _poll(lambda: ec2.describe_ipam_pools(IpamPoolIds=[pool_id])["IpamPools"][0],
                 lambda p: not p["State"].endswith("-in-progress"),
                 timeout_s=_STATE_DEADLINE_S, description=f"pool {pool_id} settled")
    assert pool["State"] in ("create-complete", "modify-complete"), (
        f"pool {pool_id} settled at {pool['State']!r}"
    )
    return pool


def _child_pool(est: _Estate, *, locale: str | None = None, **kwargs) -> str:
    """A regional pool sourced from the top pool."""
    pool = est.ec2.create_ipam_pool(
        IpamScopeId=est.scope_id, SourceIpamPoolId=est.top_pool_id,
        Locale=locale or est.ctx.region, AddressFamily="ipv4", **kwargs,
    )["IpamPool"]["IpamPoolId"]
    _wait_pool(est.ec2, pool)
    return pool


def _provision(ec2, pool_id: str, **kwargs) -> dict:
    """ProvisionIpamPoolCidr, polled to the TERMINAL record of that one request (by its id)."""
    cidr_id = ec2.provision_ipam_pool_cidr(IpamPoolId=pool_id, **kwargs)["IpamPoolCidr"][
        "IpamPoolCidrId"]
    return _poll(lambda: _cidr_record(ec2, pool_id, cidr_id),
                 lambda c: c is not None and not c["State"].startswith("pending-"),
                 timeout_s=_STATE_DEADLINE_S, description=f"pool cidr {cidr_id} settled")


def _cidr_record(ec2, pool_id: str, cidr_id: str):
    for rec in _pool_cidrs(ec2, pool_id):
        if rec.get("IpamPoolCidrId") == cidr_id:
            return rec
    return None


def _pool_cidrs(ec2, pool_id: str) -> list[dict]:
    out: list[dict] = []
    kwargs = {"IpamPoolId": pool_id}
    while True:
        page = ec2.get_ipam_pool_cidrs(**kwargs)
        out.extend(page.get("IpamPoolCidrs") or [])
        if not page.get("NextToken"):
            return out
        kwargs["NextToken"] = page["NextToken"]


def _allocations(ec2, pool_id: str) -> list[dict]:
    out: list[dict] = []
    kwargs = {"IpamPoolId": pool_id}
    while True:
        page = ec2.get_ipam_pool_allocations(**kwargs)
        out.extend(page.get("IpamPoolAllocations") or [])
        if not page.get("NextToken"):
            return out
        kwargs["NextToken"] = page["NextToken"]


def _provisioned_cidr(ec2, pool_id: str) -> str:
    cidrs = [c["Cidr"] for c in _pool_cidrs(ec2, pool_id) if c["State"] == "provisioned"]
    assert len(cidrs) == 1, f"pool {pool_id} should hold one provisioned CIDR, has {cidrs!r}"
    return cidrs[0]


def _vpc_from_pool(est: _Estate, pool_id: str, **kwargs) -> dict:
    """CreateVpc against an IPAM pool; the VPC is tracked for teardown before anything asserts."""
    name = est.ctx.unique_name("sim2real-scn-ipam-vpc-")
    tags = kwargs.pop("ExtraTags", [])
    vpc = est.ec2.create_vpc(
        Ipv4IpamPoolId=pool_id,
        TagSpecifications=[{"ResourceType": "vpc",
                            "Tags": [{"Key": "Name", "Value": name}, *tags]}],
        **kwargs,
    )["Vpc"]
    est.vpcs.append(vpc["VpcId"])
    return vpc


def _vpc_allocations(ec2, pool_id: str, *, want: int) -> list[dict]:
    """The pool's vpc-typed allocations, polled until there are `want` of them."""
    return _poll(lambda: [a for a in _allocations(ec2, pool_id) if a.get("ResourceType") == "vpc"],
                 lambda found: len(found) >= want, timeout_s=120.0, interval_s=3.0,
                 description=f"{want} vpc allocation(s) in {pool_id}")


def _poll(probe, predicate, *, timeout_s: float, interval_s: float = 3.0,
          description: str = "condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises; RAISES when the call succeeds, because real AWS rejects it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"the call succeeded ({result!r:.300}); real AWS rejects it")


def _vpc_refusal(est: _Estate, pool_id: str, **kwargs) -> str:
    """The error code CreateVpc raises against a pool; a VPC created by mistake is still torn down."""
    try:
        vpc = est.ec2.create_vpc(Ipv4IpamPoolId=pool_id, **kwargs)["Vpc"]
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    est.vpcs.append(vpc["VpcId"])
    raise AssertionError(
        f"CreateVpc against {pool_id} with {kwargs!r} succeeded as {vpc['VpcId']} "
        f"({vpc.get('CidrBlock')!r}); real AWS rejects it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
