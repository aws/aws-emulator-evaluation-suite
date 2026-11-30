"""vvd-cache-subnet-group-duplicate-name-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "vvd-cache-subnet-group-duplicate-name-rejected"
GROUP = "cache-network"
SERVICES = ["ec2", "elasticache"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A duplicate name beats an unknown subnet id in the same CreateCacheSubnetGroup call; once
    the name is freed, the identical call fails on the subnet instead. Neither rejected attempt
    mutates or creates anything.
    """
    ec2, ec = ctx.client("ec2"), ctx.client("elasticache")
    tag = ctx.unique_name("sim2real-vvd-dupg-")
    net = _network(ctx, ec2, tag)
    first = _csg(ctx, ec, tag, net["subnets"])
    assert len(first["Subnets"]) == 2, f"the positive control group holds {first['Subnets']!r}"

    doomed = ec2.create_subnet(VpcId=net["vpc"], CidrBlock="10.0.9.0/24",
                               AvailabilityZone=net["zones"][0])["Subnet"]["SubnetId"]
    ec2.delete_subnet(SubnetId=doomed)
    _poll(lambda: _absent_code(lambda: ec2.describe_subnets(SubnetIds=[doomed])),
          lambda c: c == "InvalidSubnetID.NotFound", timeout_s=60.0,
          description=f"EC2 no longer describes {doomed}")

    code, message = _error(lambda: ec.create_cache_subnet_group(
        CacheSubnetGroupName=tag, CacheSubnetGroupDescription="second", SubnetIds=[doomed]))
    assert code == "CacheSubnetGroupAlreadyExists", (
        f"a duplicate name with an unknown subnet raised {code!r}, not the name conflict"
    )
    expected_message = f"Cache subnet group {tag} already exists."
    assert message == expected_message, f"expected message {expected_message!r}, got {message!r}"

    g = ec.describe_cache_subnet_groups(CacheSubnetGroupName=tag)["CacheSubnetGroups"][0]
    assert g["CacheSubnetGroupDescription"] == "storage app subnet group", (
        f"the refused duplicate changed the description to {g['CacheSubnetGroupDescription']!r}"
    )
    assert sorted(s["SubnetIdentifier"] for s in g["Subnets"]) == sorted(net["subnets"]), (
        f"the refused duplicate changed the subnets to {g['Subnets']!r}"
    )

    ec.delete_cache_subnet_group(CacheSubnetGroupName=tag)
    code, message = _error(lambda: ec.create_cache_subnet_group(
        CacheSubnetGroupName=tag, CacheSubnetGroupDescription="second", SubnetIds=[doomed]))
    assert code == "InvalidParameterValue", (
        f"freeing the name should surface the unknown subnet, got {code!r}"
    )
    expected_message = f"Some input subnets in :[{doomed}] are invalid."
    assert message == expected_message, f"expected message {expected_message!r}, got {message!r}"

    code = _absent_code(lambda: ec.describe_cache_subnet_groups(CacheSubnetGroupName=tag))
    assert code == "CacheSubnetGroupNotFoundFault", (
        f"the second rejected attempt should create nothing, but describe answered {code!r}"
    )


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
    ctx.on_cleanup(_teardown(lambda: ec.delete_cache_subnet_group(CacheSubnetGroupName=name),
                             "CacheSubnetGroupNotFoundFault"))
    return out


def _error(fn):
    """(code, message) of the ClientError fn() raises; an unexpected success raises instead of
    returning a sentinel, since acceptance is the strongest finding a negative can make."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        return error.get("Code"), error.get("Message")
    raise AssertionError(f"the call succeeded; real AWS rejects it, got {result!r}")


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" — for asserting an ABSENCE, where a success
    is an ordinary observable rather than an impossible one."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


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


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only the resource's own not-found
    codes mean it is already gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_dependency(undo, not_found: str, budget_s: float = 300.0):
    """A cleanup retrying undo() while DependencyViolation drains dependents; raises on timeout
    or any other failure."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        deadline = time.monotonic() + budget_s
        while True:
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == not_found:
                    return
                if code != "DependencyViolation" or time.monotonic() > deadline:
                    raise
            time.sleep(5)

    return run_undo


def _vpc(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16") -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> dict:
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az, TagSpecifications=[
        {"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": tag}]}])["Subnet"]
    sid = sub["SubnetId"]
    ctx.on_cleanup(_retry_dependency(lambda: ec2.delete_subnet(SubnetId=sid),
                                     "InvalidSubnetID.NotFound"))
    return sub


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
