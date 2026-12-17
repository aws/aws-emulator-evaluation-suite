"""ipam-vpc-from-pool-localed-to-another-operating-region-rejected."""

from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipam-vpc-from-pool-localed-to-another-operating-region-rejected"
GROUP = "ipam-locale-scope"
SERVICES = ["ec2"]

_TOP_CIDR = "10.96.0.0/12"
_HOME_CIDR = "10.96.0.0/16"
_AWAY_CIDR = "10.97.0.0/16"
#: A deleting IPAM still holds the Region's IPAM slot, so a new create is refused until it is gone.
_SLOT_WAIT_S = 480.0
_SETTLE_S = 240.0
_GONE_S = 420.0


def _wait_for(read, done, *, limit_s: float, what: str, every_s: float = 2.0):
    """Read until ``done(value)`` holds; raise naming the last value when ``limit_s`` runs out."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: not reached in {limit_s}s, last read {value!r}")
        time.sleep(every_s)


def _ipam_or_none(ec2, ipam_id: str):
    try:
        found = ec2.describe_ipams(IpamIds=[ipam_id])["Ipams"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidIpamId.NotFound":
            return None
        raise
    return found[0] if found else None


def _pool(ec2, pool_id: str) -> dict:
    return ec2.describe_ipam_pools(IpamPoolIds=[pool_id])["IpamPools"][0]


def _settled_pool(ec2, pool_id: str) -> dict:
    pool = _wait_for(lambda: _pool(ec2, pool_id), lambda p: "in-progress" not in p["State"],
                     limit_s=_SETTLE_S, what=f"pool {pool_id} settling")
    assert pool["State"] == "create-complete", f"pool {pool_id} ended in {pool['State']!r}"
    return pool


def _cidr_state(ec2, pool_id: str, cidr: str):
    rows = ec2.get_ipam_pool_cidrs(IpamPoolId=pool_id,
                                   Filters=[{"Name": "cidr", "Values": [cidr]}])["IpamPoolCidrs"]
    return rows[0]["State"] if rows else None


def _provisioned(ec2, pool_id: str, cidr: str) -> None:
    ec2.provision_ipam_pool_cidr(IpamPoolId=pool_id, Cidr=cidr)
    state = _wait_for(lambda: _cidr_state(ec2, pool_id, cidr),
                      lambda s: s is not None and not s.startswith("pending-"),
                      limit_s=_SETTLE_S, what=f"{cidr} provisioning into {pool_id}")
    assert state == "provisioned", f"{cidr} in pool {pool_id} ended {state!r}"


def _vpc_allocations(ec2, pool_id: str) -> list:
    rows, token = [], None
    while True:
        page = ec2.get_ipam_pool_allocations(IpamPoolId=pool_id, **({"NextToken": token} if token else {}))
        rows += [a for a in page.get("IpamPoolAllocations", []) if a.get("ResourceType") == "vpc"]
        token = page.get("NextToken")
        if not token:
            return rows


def _labelled_vpcs(ec2, label: str) -> list:
    pages = ec2.get_paginator("describe_vpcs").paginate(
        Filters=[{"Name": "tag:Name", "Values": [label]}])
    return sorted(v["VpcId"] for page in pages for v in page["Vpcs"])


def _make_ipam(ctx, ec2, label: str, regions: list[str]) -> dict:
    """CreateIpam, waiting out only the slot refusal a still-deleting IPAM causes."""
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


def _dismantle(ec2, held: dict) -> None:
    """Cascade-delete the IPAM and wait until it is gone, then delete any VPC it allocated."""
    try:
        if held.get("ipam"):
            try:
                ec2.delete_ipam(IpamId=held["ipam"], Cascade=True)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidIpamId.NotFound":
                    raise
            _wait_for(lambda: _ipam_or_none(ec2, held["ipam"]), lambda i: i is None,
                      limit_s=_GONE_S, every_s=5.0, what="IPAM deletion")
    finally:
        failures = []
        for vpc_id in held["vpcs"]:
            try:
                ec2.delete_vpc(VpcId=vpc_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
                    failures.append(exc)
        if failures:
            raise failures[0]


def _vpc_tags(label: str) -> list:
    return [{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": label},
                                             {"Key": "sim2real", "Value": CHECK}]}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:ec2-ipam")
def run(ctx) -> None:
    """A VPC draws a CIDR only from a pool whose locale is the VPC's own Region: a regional pool
    localed to another operating Region refuses CreateVpc and no VPC appears, while its sibling
    pool localed to this Region allocates the same request.

    Reference: https://docs.aws.amazon.com/vpc/latest/ipam/create-reg-ipam.html
    """
    ec2 = ctx.client("ec2")
    others = sorted(r["RegionName"] for r in ec2.describe_regions(AllRegions=False)["Regions"]
                    if r["RegionName"] != ctx.region)
    assert others, "DescribeRegions listed no Region besides the client's own"
    away = others[0]
    label = ctx.unique_name("sim2real-ipam-loc-")

    held: dict = {"ipam": None, "vpcs": []}
    ctx.on_cleanup(lambda: _dismantle(ec2, held))
    ipam = _make_ipam(ctx, ec2, label, [ctx.region, away])
    held["ipam"] = ipam["IpamId"]
    assert re.fullmatch(r"ipam-[0-9a-f]{17}", ipam["IpamId"]), f"IpamId {ipam['IpamId']!r}"
    ipam = _wait_for(lambda: _ipam_or_none(ec2, held["ipam"]),
                     lambda i: i is not None and i["State"] != "create-in-progress",
                     limit_s=_SETTLE_S, what="IPAM creation")
    assert ipam["State"] == "create-complete", f"IPAM ended {ipam['State']!r}"
    scope = ipam["PrivateDefaultScopeId"]
    assert re.fullmatch(r"ipam-scope-[0-9a-f]{17}", scope), f"PrivateDefaultScopeId {scope!r}"

    top = ec2.create_ipam_pool(IpamScopeId=scope, AddressFamily="ipv4", Description=label)
    top_id = top["IpamPool"]["IpamPoolId"]
    assert re.fullmatch(r"ipam-pool-[0-9a-f]{17}", top_id), f"top-level IpamPoolId {top_id!r}"
    _settled_pool(ec2, top_id)
    _provisioned(ec2, top_id, _TOP_CIDR)

    def child(locale: str) -> str:
        made = ec2.create_ipam_pool(IpamScopeId=scope, SourceIpamPoolId=top_id, Locale=locale,
                                    AddressFamily="ipv4", Description=f"{label}-{locale}")
        pool_id = made["IpamPool"]["IpamPoolId"]
        assert re.fullmatch(r"ipam-pool-[0-9a-f]{17}", pool_id), f"{locale} IpamPoolId {pool_id!r}"
        assert pool_id != top_id, f"the {locale} child pool echoed its source pool's id"
        return pool_id

    away_id = child(away)
    away_pool = _settled_pool(ec2, away_id)
    assert away_pool.get("Locale") == away, f"the away pool reads locale {away_pool.get('Locale')!r}"
    _provisioned(ec2, away_id, _AWAY_CIDR)
    home_id = child(ctx.region)
    assert home_id != away_id, "the two child pools returned the same IpamPoolId"
    _settled_pool(ec2, home_id)
    _provisioned(ec2, home_id, _HOME_CIDR)

    try:
        stray = ec2.create_vpc(Ipv4IpamPoolId=away_id, Ipv4NetmaskLength=24,
                               TagSpecifications=_vpc_tags(label))["Vpc"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        held["vpcs"].append(stray["VpcId"])
        raise AssertionError(
            f"CreateVpc in {ctx.region} drew {stray.get('CidrBlock')!r} from a pool localed to {away}"
        )
    expected = ("InvalidParameterValue",
                f"The pool {away_id} is not in the current Region {ctx.region}.")
    assert got == expected, f"CreateVpc from the away pool returned {got!r}, expected {expected!r}"
    leftover = _labelled_vpcs(ec2, label)
    assert leftover == [], f"the refused CreateVpc left VPC(s) {leftover!r}"

    vpc = ec2.create_vpc(Ipv4IpamPoolId=home_id, Ipv4NetmaskLength=24,
                         TagSpecifications=_vpc_tags(label))["Vpc"]
    held["vpcs"].append(vpc["VpcId"])
    assert re.fullmatch(r"vpc-[0-9a-f]{17}", vpc["VpcId"]), f"VpcId {vpc['VpcId']!r}"
    block = ipaddress.ip_network(vpc["CidrBlock"])
    assert block.prefixlen == 24 and block.subnet_of(ipaddress.ip_network(_HOME_CIDR)), (
        f"the control VPC got {vpc['CidrBlock']!r}, expected a /24 inside {_HOME_CIDR}"
    )
    owners = _wait_for(lambda: [a.get("ResourceId") for a in _vpc_allocations(ec2, home_id)],
                       lambda ids: vpc["VpcId"] in ids, limit_s=120.0,
                       what="the control VPC's allocation in the home pool")
    assert owners == [vpc["VpcId"]], f"the home pool's vpc allocations name {owners!r}"
    labelled = _wait_for(lambda: _labelled_vpcs(ec2, label), lambda ids: vpc["VpcId"] in ids,
                         limit_s=60.0, what="the control VPC listed by its Name tag")
    assert labelled == [vpc["VpcId"]], f"VPCs carrying the run's Name tag: {labelled!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
