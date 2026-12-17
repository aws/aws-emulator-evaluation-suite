"""redis-custom-port-reaches-node-primary-and-reader-endpoints."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "redis-custom-port-reaches-node-primary-and-reader-endpoints"
GROUP = "endpoints"
SERVICES = ["elasticache"]

_PORT = 6390
_NODE_TYPE = "cache.t3.micro"
_SETTLING = ("creating", "modifying", "snapshotting", "rebooting cache cluster nodes")


def _tags(name: str) -> list[dict]:
    return [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]


def _wait_s(ctx, floor: float) -> float:
    """A wait bound from the check's remaining time, never below ``floor``."""
    left = ctx.time_left()
    return floor if left is None else max(floor, left - 120.0)


def _until(read, done, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; back off from 2 s to 30 s, raise on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _cluster_state(ec, cluster_id: str) -> str:
    try:
        found = ec.describe_cache_clusters(CacheClusterId=cluster_id)["CacheClusters"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "CacheClusterNotFound":
            return "gone"
        raise
    return found[0]["CacheClusterStatus"]


def _group_state(ec, group_id: str) -> str:
    try:
        found = ec.describe_replication_groups(ReplicationGroupId=group_id)["ReplicationGroups"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
            return "gone"
        raise
    return found[0]["Status"]


def _remove_cluster(ctx, ec, cluster_id: str) -> None:
    """Wait out a settling state, delete the cluster, then wait until it reads not found."""
    budget = _wait_s(ctx, 1200.0)
    state = _until(lambda: _cluster_state(ec, cluster_id), lambda s: s not in _SETTLING,
                   budget, f"cluster {cluster_id} leaving its settling state")
    if state not in ("gone", "deleting"):
        try:
            ec.delete_cache_cluster(CacheClusterId=cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "CacheClusterNotFound":
                raise
    _until(lambda: _cluster_state(ec, cluster_id), lambda s: s == "gone",
           budget, f"cluster {cluster_id} deleted")


def _remove_group(ctx, ec, group_id: str) -> None:
    """Wait out a settling state, delete the group with its clusters, then wait until not found."""
    budget = _wait_s(ctx, 1200.0)
    state = _until(lambda: _group_state(ec, group_id), lambda s: s not in _SETTLING,
                   budget, f"replication group {group_id} leaving its settling state")
    if state not in ("gone", "deleting"):
        try:
            ec.delete_replication_group(ReplicationGroupId=group_id, RetainPrimaryCluster=False)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ReplicationGroupNotFoundFault":
                raise
    _until(lambda: _group_state(ec, group_id), lambda s: s == "gone",
           budget, f"replication group {group_id} deleted")


def _remove_subnet_group(ec, name: str) -> None:
    try:
        ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "CacheSubnetGroupNotFoundFault":
            raise


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Delete a subnet, waiting with backoff while a released cache interface still holds it."""
    pause = 2.0
    for attempt in range(8):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _remove_network(ec, ec2, vpc_id: str, subnet_ids: list, cluster_id: str,
                    group_id: str) -> None:
    """Delete the subnets and VPC, but only once both caches placed in them read not found."""
    left = {"cluster": _cluster_state(ec, cluster_id), "group": _group_state(ec, group_id)}
    if any(state != "gone" for state in left.values()):
        raise AssertionError(
            f"network {vpc_id} kept in place: cache resources still present {left!r}"
        )
    for subnet_id in subnet_ids:
        _delete_subnet(ec2, subnet_id)
    try:
        ec2.delete_vpc(VpcId=vpc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Redis cluster and a two-node replication group created on Port 6390 serve every endpoint
    they publish, node, primary and reader, on 6390 once available, and read not found once deleted.
    """
    ec = ctx.client("elasticache")
    ec2 = ctx.client("ec2")

    cluster_id = ctx.unique_name("sim2real-ecport-")
    group_id = ctx.unique_name("sim2real-ecport-rg-")
    subnet_group = ctx.unique_name("sim2real-ecport-sng-")
    vpc_name = ctx.unique_name("sim2real-ecport-vpc-")

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the region lists fewer than two available zones: {zones!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _tags(vpc_name)}],
    )["Vpc"]["VpcId"]
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned an id of shape {vpc_id!r}"
    subnet_ids: list[str] = []
    ctx.on_cleanup(lambda: _remove_network(ec, ec2, vpc_id, subnet_ids, cluster_id, group_id))
    for index, zone in enumerate(zones[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.71.{index}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _tags(vpc_name)}],
        )["Subnet"]["SubnetId"]
        assert subnet_id.startswith("subnet-"), f"CreateSubnet returned {subnet_id!r}"
        subnet_ids.append(subnet_id)

    created_group = ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnet_group,
        CacheSubnetGroupDescription="sim2real custom port endpoints",
        SubnetIds=subnet_ids,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CacheSubnetGroup"]
    ctx.on_cleanup(lambda: _remove_subnet_group(ec, subnet_group))
    assert created_group["VpcId"] == vpc_id, (
        f"the subnet group landed in VPC {created_group['VpcId']!r}, not the one it was given"
    )

    cluster = ec.create_cache_cluster(
        CacheClusterId=cluster_id,
        Engine="redis",
        CacheNodeType=_NODE_TYPE,
        NumCacheNodes=1,
        Port=_PORT,
        CacheSubnetGroupName=subnet_group,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CacheCluster"]
    ctx.on_cleanup(lambda: _remove_cluster(ctx, ec, cluster_id))
    assert cluster["CacheClusterId"] == cluster_id, (
        f"CreateCacheCluster answered for {cluster['CacheClusterId']!r}"
    )

    group = ec.create_replication_group(
        ReplicationGroupId=group_id,
        ReplicationGroupDescription="sim2real custom port endpoints",
        Engine="redis",
        CacheNodeType=_NODE_TYPE,
        NumCacheClusters=2,
        AutomaticFailoverEnabled=False,
        Port=_PORT,
        CacheSubnetGroupName=subnet_group,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ReplicationGroup"]
    ctx.on_cleanup(lambda: _remove_group(ctx, ec, group_id))
    assert group["ReplicationGroupId"] == group_id, (
        f"CreateReplicationGroup answered for {group['ReplicationGroupId']!r}"
    )

    budget = _wait_s(ctx, 900.0)
    _until(lambda: _cluster_state(ec, cluster_id), lambda s: s == "available",
           budget, f"cluster {cluster_id} available")
    _until(lambda: _group_state(ec, group_id), lambda s: s == "available",
           budget, f"replication group {group_id} available")

    described = ec.describe_cache_clusters(
        CacheClusterId=cluster_id, ShowCacheNodeInfo=True
    )["CacheClusters"][0]
    nodes = described["CacheNodes"]
    assert len(nodes) == 1, f"a one-node cluster lists {len(nodes)} cache nodes: {nodes!r}"
    node_endpoint = nodes[0]["Endpoint"]
    assert node_endpoint["Port"] == _PORT, (
        f"the cluster's node endpoint serves port {node_endpoint['Port']!r}, expected {_PORT}"
    )
    assert node_endpoint["Address"], f"the node endpoint has no address: {node_endpoint!r}"

    rg = ec.describe_replication_groups(ReplicationGroupId=group_id)["ReplicationGroups"][0]
    node_groups = rg["NodeGroups"]
    assert len(node_groups) == 1, f"a cluster-mode-disabled group lists {len(node_groups)} shards"
    primary = node_groups[0]["PrimaryEndpoint"]
    reader = node_groups[0]["ReaderEndpoint"]
    assert primary["Port"] == _PORT, (
        f"the primary endpoint serves port {primary['Port']!r}, expected {_PORT}"
    )
    assert reader["Port"] == _PORT, (
        f"the reader endpoint serves port {reader['Port']!r}, expected {_PORT}"
    )
    assert primary["Address"] and reader["Address"] and primary["Address"] != reader["Address"], (
        f"the primary and reader endpoints must be two distinct addresses: {primary!r} {reader!r}"
    )
    members = sorted(rg["MemberClusters"])
    assert len(members) == 2, f"a two-node group lists member clusters {members!r}"
    member_ports = sorted(
        m["ReadEndpoint"]["Port"] for m in node_groups[0]["NodeGroupMembers"]
    )
    assert member_ports == [_PORT, _PORT], (
        f"the group's node read endpoints serve ports {member_ports!r}, expected {_PORT} on both"
    )

    # The member clusters, read through DescribeCacheClusters, carry the group's port too.
    for member in members:
        member_nodes = ec.describe_cache_clusters(
            CacheClusterId=member, ShowCacheNodeInfo=True
        )["CacheClusters"][0]["CacheNodes"]
        ports = [n["Endpoint"]["Port"] for n in member_nodes]
        assert ports == [_PORT], f"member cluster {member} lists node ports {ports!r}"

    _remove_group(ctx, ec, group_id)
    _remove_cluster(ctx, ec, cluster_id)

    code, message = _refusal(lambda: ec.describe_cache_clusters(CacheClusterId=cluster_id))
    assert code == "CacheClusterNotFound", f"the deleted cluster read code {code!r}"
    assert message.startswith("CacheCluster not found: ") and message.endswith(cluster_id), (
        f"the deleted cluster's not-found message does not name it: {message!r}"
    )
    code, message = _refusal(lambda: ec.describe_replication_groups(ReplicationGroupId=group_id))
    assert code == "ReplicationGroupNotFoundFault", f"the deleted group read code {code!r}"
    assert message.startswith("ReplicationGroup ") and message.endswith(" not found."), (
        f"the deleted group's not-found message is {message!r}"
    )
    assert group_id in message, f"the deleted group's not-found message does not name it: {message!r}"
    for member in members:
        code, message = _refusal(lambda m=member: ec.describe_cache_clusters(CacheClusterId=m))
        assert code == "CacheClusterNotFound", (
            f"a member cluster after the group's delete read code {code!r}"
        )
        assert message.startswith("CacheCluster not found: ") and message.endswith(member), (
            f"a member cluster's not-found message does not name it: {message!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
