"""prepare-migration-dual-stack-target-rejected."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prepare-migration-dual-stack-target-rejected"
GROUP = "negative-classes"
SERVICES = ["elasticache"]

_VPC_CIDR = "10.88.0.0/16"
_SOURCE_PORT = 6379


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _budget(ctx, floor_s: float) -> float:
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - 60.0)


def _quietly(undo, *gone_codes: str):
    """A teardown running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _cache(ec, name: str) -> dict:
    found = ec.describe_serverless_caches(ServerlessCacheName=name)["ServerlessCaches"]
    assert len(found) == 1, f"describing {name!r} returned {len(found)} caches"
    return found[0]


def _until_available(ctx, ec, name: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        cache = _cache(ec, name)
        if cache["Status"] == "available":
            return cache
        assert cache["Status"] != "create-failed", f"cache {name!r} failed to create: {cache!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"cache {name!r} still {cache['Status']!r} at its deadline")
        time.sleep(2)


def _until_gone(ctx, ec, name: str) -> None:
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        try:
            ec.describe_serverless_caches(ServerlessCacheName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ServerlessCacheNotFoundFault":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"cache {name!r} was still listed at its deletion deadline")
        time.sleep(2)


def _drop_cache(ctx, ec, name: str) -> None:
    """Delete the cache once it leaves a transitional state, then wait until it is gone."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    attempts = 0
    while True:
        attempts += 1
        try:
            ec.delete_serverless_cache(ServerlessCacheName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ServerlessCacheNotFoundFault":
                return
            if code != "InvalidServerlessCacheStateFault" or attempts >= 10:
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(min(30.0, 2.0 * attempts))
    _until_gone(ctx, ec, name)


def _drop_subnet(ec2, subnet_id: str) -> None:
    """Delete a subnet, waiting out the cache's network interfaces as they are released."""
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(30.0, 2.0 * (attempt + 1)))


def _ipv6_block(ctx, ec2, vpc_id: str) -> ipaddress.IPv6Network:
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
        for assoc in vpc.get("Ipv6CidrBlockAssociationSet", []):
            if assoc["Ipv6CidrBlockState"]["State"] == "associated":
                return ipaddress.ip_network(assoc["Ipv6CidrBlock"])
        if time.monotonic() > deadline:
            raise AssertionError(f"the VPC's IPv6 block never associated: {vpc!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PrepareMigration targeting an available dual-stack serverless cache is refused with
    InvalidParameterValue before any migration exists: the cache stays available with no
    migration and still accepts a change, and once deleted the call answers not-found.

    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/migration-to-serverless-troubleshooting.html
    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/migration-to-serverless-prerequisites.html
    """
    ec2 = ctx.client("ec2")
    ec = ctx.client("elasticache")
    label = ctx.unique_name("sim2real-ec-ds-")

    def tagged(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": label},
                                                 {"Key": "sim2real", "Value": CHECK}]}]

    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR, AmazonProvidedIpv6CidrBlock=True, TagSpecifications=tagged("vpc")
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_quietly(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    v6 = _ipv6_block(ctx, ec2, vpc_id)

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 3, f"the Region offered {zones!r}, fewer than three zones"
    v4_blocks = list(ipaddress.ip_network(_VPC_CIDR).subnets(new_prefix=24))
    v6_blocks = list(v6.subnets(new_prefix=64))
    subnet_ids = []
    for i, zone in enumerate(zones[:3]):
        sid = ec2.create_subnet(
            VpcId=vpc_id, AvailabilityZone=zone, CidrBlock=str(v4_blocks[i]),
            Ipv6CidrBlock=str(v6_blocks[i]), TagSpecifications=tagged("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _drop_subnet(ec2, s))
        subnet_ids.append(sid)

    name = label
    ec.create_serverless_cache(
        ServerlessCacheName=name,
        Engine="valkey",
        Description="dual-stack target",
        SubnetIds=subnet_ids,
        NetworkType="dual_stack",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _drop_cache(ctx, ec, n))
    before = _until_available(ctx, ec, name)
    assert before["NetworkType"] == "dual_stack", f"the cache reports {before['NetworkType']!r}"
    assert "Migration" not in before, f"a new cache already reports a migration: {before['Migration']!r}"

    # The source is an unassigned address in the check's own subnet: nothing is ever dialed.
    source = str(v4_blocks[0].network_address + 10)
    refused = _refusal(lambda: ec.prepare_migration(
        ServerlessCacheName=name,
        CustomerNodeEndpointList=[{"Address": source, "Port": _SOURCE_PORT}],
    ))
    assert refused == (
        "InvalidParameterValue",
        "Migration is not supported for serverless caches with Dual Stack network type.",
    ), (
        f"PrepareMigration on a dual-stack target answered {refused!r}"
    )

    after = _cache(ec, name)
    assert after["Status"] == "available", f"the refused prepare moved the cache to {after['Status']!r}"
    assert "Migration" not in after, f"the refused prepare left a migration: {after['Migration']!r}"

    # Positive control: the cache itself still accepts a change, read back independently.
    ec.modify_serverless_cache(ServerlessCacheName=name, Description="dual-stack still modifiable")
    changed = _until_available(ctx, ec, name)
    assert changed["Description"] == "dual-stack still modifiable", (
        f"the description read back as {changed['Description']!r}"
    )

    ec.delete_serverless_cache(ServerlessCacheName=name)
    _until_gone(ctx, ec, name)
    gone = _refusal(lambda: ec.prepare_migration(
        ServerlessCacheName=name,
        CustomerNodeEndpointList=[{"Address": source, "Port": _SOURCE_PORT}],
    ))
    assert gone == (
        "ServerlessCacheNotFoundFault",
        f"Serverless cache with name {name} not found.",
    ), f"PrepareMigration on the deleted cache answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
