"""vvd-cache-subnet-group-name-stored-lowercase-and-collides-ignoring-case."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vvd-cache-subnet-group-name-stored-lowercase-and-collides-ignoring-case"
GROUP = "cache-network"
SERVICES = ["ec2", "elasticache"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A cache subnet group named in upper case is stored lowercase and resolves by either spelling;
    creating its lowercase twin is refused CacheSubnetGroupAlreadyExists and leaves it unchanged, and
    once deleted the lowercase name is free again, so a re-run under another case cannot fork it."""
    ec2, ec = ctx.client("ec2"), ctx.client("elasticache")
    lower = ctx.unique_name("sim2real-vvd-case-")
    upper = lower.upper()
    subnets = _network(ctx, ec2, lower)

    created = ec.create_cache_subnet_group(CacheSubnetGroupName=upper, SubnetIds=subnets,
                                           CacheSubnetGroupDescription="first",
                                           Tags=_TAGS)["CacheSubnetGroup"]
    ctx.on_cleanup(_teardown(lambda: ec.delete_cache_subnet_group(CacheSubnetGroupName=lower),
                             "CacheSubnetGroupNotFoundFault"))
    assert created["CacheSubnetGroupName"] == lower, (
        f"CreateCacheSubnetGroup({upper!r}) stored {created['CacheSubnetGroupName']!r}, expected {lower!r}"
    )
    by_upper = ec.describe_cache_subnet_groups(CacheSubnetGroupName=upper)["CacheSubnetGroups"]
    assert [g["CacheSubnetGroupName"] for g in by_upper] == [lower], (
        f"DescribeCacheSubnetGroups({upper!r}) resolved {[g['CacheSubnetGroupName'] for g in by_upper]!r}"
    )

    got = _error(lambda: ec.create_cache_subnet_group(
        CacheSubnetGroupName=lower, SubnetIds=subnets[:1], CacheSubnetGroupDescription="second"))
    expected = ("CacheSubnetGroupAlreadyExists", f"Cache subnet group {lower} already exists.")
    assert got == expected, f"the lowercase twin: expected {expected!r}, got {got!r}"
    kept = ec.describe_cache_subnet_groups(CacheSubnetGroupName=lower)["CacheSubnetGroups"][0]
    assert (kept["CacheSubnetGroupDescription"],
            sorted(s["SubnetIdentifier"] for s in kept["Subnets"])) == ("first", sorted(subnets)), (
        f"the refused twin changed the group to {kept!r}"
    )

    ec.delete_cache_subnet_group(CacheSubnetGroupName=upper)
    gone = _error(lambda: ec.describe_cache_subnet_groups(CacheSubnetGroupName=lower))
    expected = ("CacheSubnetGroupNotFoundFault", f"Cache subnet group {lower} not found.")
    assert gone == expected, f"after deleting by {upper!r}: expected {expected!r}, got {gone!r}"
    again = ec.create_cache_subnet_group(CacheSubnetGroupName=lower, SubnetIds=subnets[:1],
                                         CacheSubnetGroupDescription="second",
                                         Tags=_TAGS)["CacheSubnetGroup"]
    assert again["CacheSubnetGroupName"] == lower, f"the freed name recreated as {again!r}"


def _error(fn):
    """(code, message) of the refusal; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; it must be refused")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_dependency(undo, not_found: str, budget_s: float = 300.0):
    """A cleanup retrying DependencyViolation while dependents drain; any other failure raises."""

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


def _network(ctx, ec2, tag: str) -> list[str]:
    """A VPC with one /24 subnet in each of the first two available zones; returns the subnets."""
    tags_for = lambda kind: [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": tag}]}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16", TagSpecifications=tags_for("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]][:2]
    assert len(zones) == 2, f"the region offers {zones!r}; this check needs two available zones"
    subnets = []
    for i, zone in enumerate(zones, start=1):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.0.{i}.0/24", AvailabilityZone=zone,
                                TagSpecifications=tags_for("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(_retry_dependency(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                         "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    return subnets


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
