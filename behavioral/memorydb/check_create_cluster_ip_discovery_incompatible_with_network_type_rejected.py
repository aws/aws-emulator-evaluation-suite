"""create-cluster-ip-discovery-incompatible-with-network-type-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-ip-discovery-incompatible-with-network-type-rejected"
GROUP = "clusters"
SERVICES = ["memorydb"]

_NODE_TYPE = "db.t4g.small"


def _refusal(call) -> tuple[str, str]:
    """The (code, message) a refused ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _cluster_status(mdb, name: str):
    """The cluster's status, or None once DescribeClusters no longer knows it."""
    try:
        found = mdb.describe_clusters(ClusterName=name)["Clusters"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFoundFault":
            return None
        raise
    return found[0]["Status"] if found else None


def _remove_cluster(ctx, mdb, name: str) -> None:
    """Delete a cluster an accepted request would have made and wait until it is gone."""
    if _cluster_status(mdb, name) is None:
        return
    deadline = time.monotonic() + (ctx.time_left() or 1800.0)
    while True:
        try:
            mdb.delete_cluster(ClusterName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFoundFault":
                return
            if code != "InvalidClusterStateFault" or time.monotonic() > deadline:
                raise
        time.sleep(2)
    while _cluster_status(mdb, name) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {name} was still listed when the cleanup ran out of time")
        time.sleep(2)


def _remove_subnet_group(mdb, name: str) -> None:
    try:
        mdb.delete_subnet_group(SubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "SubnetGroupNotFoundFault":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster refuses IpDiscovery ipv6 on an ipv4 NetworkType and leaves no cluster; an
    agreeing pair passes that rule and reaches the ACL lookup, so nothing billed is created.
    """
    mdb = ctx.client("memorydb")
    net = ctx.network()
    name = ctx.unique_name("sim2real-mdbip-").lower()
    labels = [{"Key": "sim2real", "Value": CHECK}]

    mdb.create_subnet_group(
        SubnetGroupName=name,
        Description="sim2real memorydb ip discovery rule",
        SubnetIds=net.subnet_ids,
        Tags=labels,
    )
    ctx.on_cleanup(lambda n=name: _remove_subnet_group(mdb, n))
    ctx.on_cleanup(lambda n=name: _remove_cluster(ctx, mdb, n))

    def create(network_type: str, ip_discovery: str, acl: str):
        return mdb.create_cluster(
            ClusterName=name,
            NodeType=_NODE_TYPE,
            NumShards=1,
            NumReplicasPerShard=0,
            ACLName=acl,
            SubnetGroupName=name,
            SecurityGroupIds=[net.security_group_id],
            SnapshotRetentionLimit=0,
            NetworkType=network_type,
            IpDiscovery=ip_discovery,
            Tags=labels,
        )

    code, message = _refusal(lambda: create("ipv4", "ipv6", "open-access"))
    assert (code, message) == (
        "InvalidParameterValueException",
        "ipv4 network type does not support ipv6 ip discovery",
    ), f"IpDiscovery ipv6 on NetworkType ipv4 was answered {code!r}: {message!r}"

    gone = _refusal(lambda: mdb.describe_clusters(ClusterName=name))
    assert gone == ("ClusterNotFoundFault", f"Cluster {name} not found."), (
        f"after the refused request DescribeClusters answered {gone!r}, not cluster-not-found"
    )

    # An absent ACL refuses the agreeing pair after the IP rule and the mismatched pair before it.
    absent_acl = f"{name}-acl"
    control = _refusal(lambda: create("ipv4", "ipv4", absent_acl))
    assert control == ("ACLNotFoundFault", f"ACL {absent_acl} not found"), (
        f"NetworkType ipv4 with IpDiscovery ipv4 was answered {control!r}, not ACL-not-found"
    )
    first = _refusal(lambda: create("ipv4", "ipv6", absent_acl))
    assert first == (
        "InvalidParameterValueException",
        "ipv4 network type does not support ipv6 ip discovery",
    ), f"the mismatched pair with an absent ACL was answered {first!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
