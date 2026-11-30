"""vvd-cli-cache-subnet-group-matches-sdk."""

from __future__ import annotations

import json
import subprocess
import time

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "vvd-cli-cache-subnet-group-matches-sdk"
GROUP = "cache-network"
SERVICES = ["ec2", "elasticache"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CLI `--subnet-ids A B` create (a space-separated list expanded above the query protocol's
    SubnetIds.member.N) must derive the same VpcId and zones as an SDK-built twin, and be listed by
    the CLI's own describe.
    """
    require_tools("aws")
    ec2, ec = ctx.client("ec2"), ctx.client("elasticache")
    tag = ctx.unique_name("sim2real-vvd-clig-")
    twin = ctx.unique_name("sim2real-vvd-sdkg-")
    net = _network(ctx, ec2, tag)
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec.delete_cache_subnet_group(CacheSubnetGroupName=tag), f"cache subnet group {tag}"))
    made = json.loads(_cli(ctx, ["elasticache", "create-cache-subnet-group",
                                 "--cache-subnet-group-name", tag,
                                 "--cache-subnet-group-description", "storage app subnet group",
                                 "--subnet-ids", *net["subnets"], "--output", "json"]))
    assert made["CacheSubnetGroup"]["VpcId"] == net["vpc"], f"the CLI answered {made!r}"
    sdk = _csg(ctx, ec, twin, net["subnets"])

    listed = json.loads(_cli(ctx, ["elasticache", "describe-cache-subnet-groups",
                                   "--cache-subnet-group-name", tag, "--output", "json"]))
    groups = listed["CacheSubnetGroups"]
    assert len(groups) == 1, f"the CLI describe returned {len(groups)} groups"

    def shape(g):
        return (g["VpcId"], g["CacheSubnetGroupDescription"],
                sorted((s["SubnetIdentifier"], s["SubnetAvailabilityZone"]["Name"]) for s in g["Subnets"]))

    assert shape(groups[0]) == shape(sdk), f"CLI-built {shape(groups[0])!r} differs from SDK-built {shape(sdk)!r}"
    assert len(shape(sdk)[2]) == 2, f"the groups hold {shape(sdk)[2]!r}, expected both subnets"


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


def _azs(ec2, n: int = 2) -> list[str]:
    """The first n AVAILABLE zones in API order, which is how the reference trajectory picks them."""
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    assert len(zones) >= n, (
        f"region {ec2.meta.region_name!r} has {len(zones)} available zones; this check needs {n}"
    )
    return zones[:n]


def _retry_delete(call, what: str) -> None:
    """One teardown call, retried while a dependency drains; raises if the resource survives."""
    last = None
    for _ in range(40):
        try:
            call()
            return
        except Exception as exc:
            last = exc
            text = str(exc)
            if "NotFound" in text or "does not exist" in text:
                return
            if "DependencyViolation" not in text and "InUse" not in text:
                raise
            time.sleep(5)
    raise AssertionError(f"could not delete {what}: {last}")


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


def _cli(ctx, args: list[str]) -> str:
    """Run the aws CLI against the target and return stripped stdout.

    env=ctx.subprocess_env() is not optional: it carries the account's credentials (or the
    emulator endpoint) and strips the ambient profile, which belongs to another account.
    """
    proc = subprocess.run(["aws", *args], env=ctx.subprocess_env(), capture_output=True,
                          text=True, timeout=300)
    assert proc.returncode == 0, f"aws {' '.join(args)} exited {proc.returncode}: {proc.stderr[-400:]}"
    return proc.stdout.strip()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
