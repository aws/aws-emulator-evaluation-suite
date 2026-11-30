"""vvd-cache-subnet-group-unknown-subnet-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "vvd-cache-subnet-group-unknown-subnet-rejected"
GROUP = "cache-network"
SERVICES = ["ec2", "elasticache"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A subnet id EC2 does not know — deleted a moment ago, or never allocated — is refused with
    InvalidParameterValue and creates nothing. ElastiCache resolves each id against EC2's live
    state rather than storing the string, and a still-live subnet resolves normally in the same shape.
    """
    ec2, ec = ctx.client("ec2"), ctx.client("elasticache")
    tag = ctx.unique_name("sim2real-vvd-unk-")
    net = _network(ctx, ec2, tag)
    doomed = ec2.create_subnet(VpcId=net["vpc"], CidrBlock="10.0.9.0/24",
                               AvailabilityZone=net["zones"][0])["Subnet"]["SubnetId"]
    ec2.delete_subnet(SubnetId=doomed)
    _poll(lambda: _absent_code(lambda: ec2.describe_subnets(SubnetIds=[doomed])),
          lambda c: c == "InvalidSubnetID.NotFound", timeout_s=60.0,
          description=f"EC2 no longer describes {doomed}")
    bad = ctx.unique_name("sim2real-vvd-unkb-")

    got = _error(lambda: ec.create_cache_subnet_group(
        CacheSubnetGroupName=bad, CacheSubnetGroupDescription="d", SubnetIds=[doomed]))
    assert got == ("InvalidParameterValue", f"Some input subnets in :[{doomed}] are invalid."), (
        f"a deleted subnet id raised {got!r}")
    never = "subnet-0123456789abcdef0"
    got = _error(lambda: ec.create_cache_subnet_group(
        CacheSubnetGroupName=bad, CacheSubnetGroupDescription="d", SubnetIds=[never]))
    assert got == ("InvalidParameterValue", f"Some input subnets in :[{never}] are invalid."), (
        f"a never-existing subnet id raised {got!r}")
    got = _absent(lambda: ec.describe_cache_subnet_groups(CacheSubnetGroupName=bad))
    assert got == ("CacheSubnetGroupNotFoundFault", f"Cache subnet group {bad} not found."), (
        f"the refused group describes ({got!r})")

    # Positive control: the live subnets resolve.
    good = _csg(ctx, ec, tag, net["subnets"])
    assert good["VpcId"] == net["vpc"], f"the control group resolved VpcId {good['VpcId']!r}"


def _network(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16", n: int = 2) -> dict:
    """The trajectory's network: a /16 VPC and one /24 per zone in the first n available zones."""
    vpc = _vpc(ctx, ec2, tag, cidr)
    zones = _azs(ec2, n)
    base = cidr.rsplit(".", 2)[0]
    subs = [_subnet(ctx, ec2, vpc, f"{base}.{i}.0/24", az, tag)["SubnetId"]
            for i, az in enumerate(zones, start=1)]
    return {"vpc": vpc, "zones": zones, "subnets": subs}


def _csg(ctx, ec, name: str, subnets: list[str], desc: str = "storage app subnet group") -> dict:
    out = ec.create_cache_subnet_group(CacheSubnetGroupName=name, CacheSubnetGroupDescription=desc,
                                       SubnetIds=subnets)["CacheSubnetGroup"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec.delete_cache_subnet_group(CacheSubnetGroupName=name), f"cache subnet group {name}"))
    return out


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. A call that SUCCEEDS is the strongest finding a
    negative can make, so it raises rather than returning a sentinel that reads like a mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _azs(ec2, n: int = 2) -> list[str]:
    """The first n AVAILABLE zones in API order, which is how the reference trajectory picks them."""
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    assert len(zones) >= n, (
        f"region {ec2.meta.region_name!r} has {len(zones)} available zones; this check needs {n}"
    )
    return zones[:n]


def _retry_delete(call, what: str) -> None:
    """One teardown call, retried while a dependency drains; raises if it cannot finish."""
    last = None
    for _ in range(40):
        try:
            call()
            return
        except Exception as exc:  # noqa: BLE001 - re-raised below unless it is a known transient
            last = exc
            text = str(exc)
            if "NotFound" in text or "does not exist" in text:
                return
            if "DependencyViolation" not in text and "InUse" not in text:
                raise
            time.sleep(5)
    raise AssertionError(f"could not delete {what} after retries: {last}")


def _vpc(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16") -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> dict:
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az, TagSpecifications=[
        {"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": tag}]}])["Subnet"]
    sid = sub["SubnetId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_subnet(SubnetId=sid), f"subnet {sid}"))
    return sub


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" when it SUCCEEDS — for asserting an ABSENCE,
    where a success is an ordinary observable (the resource is still there) rather than an
    impossible one."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _absent(fn) -> tuple[str, str | None]:
    """The (code, message) fn() raises, or ("<succeeded>", None) when it SUCCEEDS — for asserting
    an ABSENCE, where a success is an ordinary observable rather than an impossible one."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    return "<succeeded>", None


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
