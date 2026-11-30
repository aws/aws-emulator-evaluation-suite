"""vvd-valkey-replication-group-lives-in-the-vpc-and-pins-its-network."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "vvd-valkey-replication-group-lives-in-the-vpc-and-pins-its-network"
GROUP = "cache-network"
SERVICES = ["ec2", "elasticache"]

#: Create -> available takes ~9 min and delete -> gone ~4 min; AWS bounds neither, so both deadlines
#: are sized for the tail.
_AVAILABLE_DEADLINE_S = 1500
_GONE_DEADLINE_S = 900


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A one-node Valkey 8.0 group settles available with its defaults, its ElastiCache ENI in the
    node's subnet and default security group; while it lives the subnet group, subnet and VPC refuse
    deletion, and deleting it releases the ENI. Duplicate create and delete-while-creating refuse."""
    ec2, ec = ctx.client("ec2"), ctx.client("elasticache")
    tag = ctx.unique_name("sim2real-vvd-rg-")
    rg = ctx.unique_name("s2r-vvd-")
    net = _network(ctx, ec2, tag)
    _csg(ctx, ec, tag, net["subnets"])
    ctx.on_cleanup(lambda: _drop_rg_and_wait(ec, rg, _AVAILABLE_DEADLINE_S + _GONE_DEADLINE_S))

    made = ec.create_replication_group(**_rg_args(rg, tag))["ReplicationGroup"]
    assert (made["Status"], made["MemberClusters"]) == ("creating", [f"{rg}-001"]), (
        f"CreateReplicationGroup answered status={made['Status']!r} members={made['MemberClusters']!r}"
    )
    got = _error(lambda: ec.create_replication_group(**_rg_args(rg, tag)))
    want = ("ReplicationGroupAlreadyExists", "Replication group with specified name already exists.")
    assert got == want, f"a duplicate replication group raised {got!r}, expected {want!r}"
    got = _error(lambda: ec.delete_replication_group(ReplicationGroupId=rg))
    want = ("InvalidReplicationGroupState", f"Cache cluster {rg}-001 is not in a valid state to be deleted.")
    assert got == want, f"deleting a creating group raised {got!r}, expected {want!r}"

    status = _poll(lambda: _rg_status(ec, rg), lambda s: s != "creating",
                   timeout_s=_AVAILABLE_DEADLINE_S, interval_s=15.0, description=f"{rg} left creating")
    assert status == "available", f"the replication group settled in {status!r}"
    g = ec.describe_replication_groups(ReplicationGroupId=rg)["ReplicationGroups"][0]
    got = {k: g.get(k) for k in ("Engine", "CacheNodeType", "ClusterEnabled", "ClusterMode",
                                 "AutomaticFailover", "MultiAZ", "TransitEncryptionEnabled",
                                 "TransitEncryptionMode", "AtRestEncryptionEnabled",
                                 "AuthTokenEnabled", "NetworkType", "MemberClusters")}
    want = {"Engine": "valkey", "CacheNodeType": "cache.t3.micro", "ClusterEnabled": False,
            "ClusterMode": "disabled", "AutomaticFailover": "disabled", "MultiAZ": "disabled",
            "TransitEncryptionEnabled": True, "TransitEncryptionMode": "required",
            "AtRestEncryptionEnabled": True, "AuthTokenEnabled": False, "NetworkType": "ipv4",
            "MemberClusters": [f"{rg}-001"]}
    assert got == want, f"the available group reads {got!r}, expected {want!r}"
    assert len(g["NodeGroups"]) == 1 and len(g["NodeGroups"][0]["NodeGroupMembers"]) == 1, (
        f"a one-node group reports node groups {g['NodeGroups']!r}"
    )
    member = g["NodeGroups"][0]["NodeGroupMembers"][0]
    primary_port = g["NodeGroups"][0]["PrimaryEndpoint"]["Port"]
    assert member["CurrentRole"] == "primary" and isinstance(primary_port, int) and primary_port > 0, (
        f"the only member reads role={member['CurrentRole']!r}, primary port "
        f"{g['NodeGroups'][0]['PrimaryEndpoint']['Port']!r}"
    )

    node = ec.describe_cache_clusters(CacheClusterId=f"{rg}-001")["CacheClusters"][0]
    assert (node["CacheSubnetGroupName"], node["EngineVersion"].split(".")[:2]) == (tag, ["8", "0"]), (
        f"the node reads subnet group {node['CacheSubnetGroupName']!r}, engine {node['EngineVersion']!r}"
    )
    assert node["CacheParameterGroup"]["CacheParameterGroupName"] == "default.valkey8", (
        f"the node's parameter group is {node['CacheParameterGroup']!r}"
    )
    zone = node["PreferredAvailabilityZone"]
    assert zone in net["zones"], f"the node landed in {zone!r}, outside the subnet group's {net['zones']!r}"
    home = net["subnets"][net["zones"].index(zone)]
    enis = ec2.describe_network_interfaces(Filters=[{"Name": "vpc-id", "Values": [net["vpc"]]}])["NetworkInterfaces"]
    assert [(e["SubnetId"], e.get("RequesterId")) for e in enis] == [(home, "amazon-elasticache")], (
        f"the VPC's interfaces are {[(e['SubnetId'], e.get('RequesterId')) for e in enis]!r}; expected one "
        f"ElastiCache-requested ENI in {home!r}"
    )
    default_sg = ec2.describe_security_groups(Filters=[
        {"Name": "vpc-id", "Values": [net["vpc"]]}, {"Name": "group-name", "Values": ["default"]}])["SecurityGroups"]
    assert [x["GroupId"] for x in enis[0]["Groups"]] == [default_sg[0]["GroupId"]], (
        f"the node ENI is in groups {enis[0]['Groups']!r}; the VPC default is {default_sg[0]['GroupId']!r}"
    )

    got = _error(lambda: ec.delete_cache_subnet_group(CacheSubnetGroupName=tag))
    want = ("CacheSubnetGroupInUse", f"Cache subnet group {tag} is currently in use by a cache cluster.")
    assert got == want, f"deleting the in-use subnet group raised {got!r}, expected {want!r}"
    got = _error(lambda: ec.modify_cache_subnet_group(
        CacheSubnetGroupName=tag, SubnetIds=[s for s in net["subnets"] if s != home]))
    want = ("SubnetInUse", f"The subnet ID {home} is in use.")
    assert got == want, f"modifying the node's subnet out of the group raised {got!r}, expected {want!r}"
    got = _error(lambda: ec2.delete_subnet(SubnetId=home))
    want = ("DependencyViolation", f"The subnet '{home}' has dependencies and cannot be deleted.")
    assert got == want, f"deleting the node's subnet raised {got!r}, expected {want!r}"
    got = _error(lambda: ec2.delete_vpc(VpcId=net["vpc"]))
    want = ("DependencyViolation", f"The vpc '{net['vpc']}' has dependencies and cannot be deleted.")
    assert got == want, f"deleting the VPC under a live cache raised {got!r}, expected {want!r}"

    ec.delete_replication_group(ReplicationGroupId=rg, RetainPrimaryCluster=False)
    gone = _poll(lambda: _rg_status(ec, rg), lambda s: s == "GONE", timeout_s=_GONE_DEADLINE_S,
                 interval_s=15.0, description=f"{rg} deleted")
    assert gone == "GONE", f"the deleted group still reads {gone!r}"
    ec.delete_cache_subnet_group(CacheSubnetGroupName=tag)
    left = _poll(lambda: ec2.describe_network_interfaces(
        Filters=[{"Name": "vpc-id", "Values": [net["vpc"]]}])["NetworkInterfaces"],
        lambda e: e == [], timeout_s=300.0, interval_s=10.0, description="the node ENI released")
    assert left == [], f"the VPC still holds interfaces {left!r} after the group is gone"


_MANAGED_TAG = {"Key": "sim2real:managed", "Value": "true"}


def _network(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16", n: int = 2) -> dict:
    """A /16 VPC and one /24 per zone in the first n available zones."""
    vpc = _vpc(ctx, ec2, tag, cidr)
    zones = _azs(ec2, n)
    base = cidr.rsplit(".", 2)[0]
    subs = [_subnet(ctx, ec2, vpc, f"{base}.{i}.0/24", az, tag)["SubnetId"]
            for i, az in enumerate(zones, start=1)]
    return {"vpc": vpc, "zones": zones, "subnets": subs}


def _csg(ctx, ec, name: str, subnets: list[str], desc: str = "storage app subnet group") -> dict:
    out = ec.create_cache_subnet_group(CacheSubnetGroupName=name, CacheSubnetGroupDescription=desc,
                                       SubnetIds=subnets, Tags=[_MANAGED_TAG])["CacheSubnetGroup"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec.delete_cache_subnet_group(CacheSubnetGroupName=name), f"cache subnet group {name}"))
    return out


def _rg_args(rg_id: str, group: str, **over) -> dict:
    """The CreateReplicationGroup request, with fields overridable."""
    args = dict(ReplicationGroupId=rg_id, ReplicationGroupDescription="Valkey cluster for storage application",
                Engine="valkey", EngineVersion="8.0", CacheNodeType="cache.t3.micro",
                NumCacheClusters=1, CacheSubnetGroupName=group, TransitEncryptionEnabled=True,
                Tags=[_MANAGED_TAG])
    args.update(over)
    return args


def _rg_status(ec, rg_id: str) -> str:
    from botocore.exceptions import ClientError

    try:
        return ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"][0]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
            return "GONE"
        raise


def _drop_rg_and_wait(ec, rg_id: str, deadline_s: float) -> None:
    """Delete the group once it can be deleted, then wait for it to disappear; raises if it cannot.

    A `creating` group refuses DeleteReplicationGroup, and the network deletes need the node ENI gone."""
    end = time.monotonic() + deadline_s
    while time.monotonic() < end:
        status = _rg_status(ec, rg_id)
        if status == "GONE":
            return
        if status in ("available", "create-failed"):
            try:
                ec.delete_replication_group(ReplicationGroupId=rg_id, RetainPrimaryCluster=False)
            except Exception as exc:  # noqa: BLE001
                if "InvalidReplicationGroupState" not in str(exc):
                    raise
        time.sleep(15)
    raise RuntimeError(f"replication group {rg_id} still present after {deadline_s}s")


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises itself when the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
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
    """The first n available zones in API order."""
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    assert len(zones) >= n, (
        f"region {ec2.meta.region_name!r} has {len(zones)} available zones; this check needs {n}"
    )
    return zones[:n]


def _retry_delete(call, what: str) -> None:
    """One teardown call, retried while a dependency drains; RAISES when it cannot complete."""
    last = None
    for _ in range(40):
        try:
            call()
            return
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            last = exc
            text = str(exc)
            if "NotFound" in text or "does not exist" in text:
                return
            if "DependencyViolation" not in text and "InUse" not in text:
                break
            time.sleep(5)
    raise RuntimeError(f"could not delete {what}: {last}")


def _vpc(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16") -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}, _MANAGED_TAG]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> dict:
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az, TagSpecifications=[
        {"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": tag}, _MANAGED_TAG]}])["Subnet"]
    sid = sub["SubnetId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_subnet(SubnetId=sid), f"subnet {sid}"))
    return sub


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
