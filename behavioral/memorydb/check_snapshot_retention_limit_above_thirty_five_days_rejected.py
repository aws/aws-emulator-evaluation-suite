"""snapshot-retention-limit-above-thirty-five-days-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapshot-retention-limit-above-thirty-five-days-rejected"
GROUP = "cluster-create-rules"
SERVICES = ["memorydb"]

_NODE = "db.t4g.small"
_MAX_RETENTION_DAYS = 35

def _refused_with(call) -> tuple[str, str]:
    """Code and message of the ClientError ``call`` raises; raises itself when ``call`` succeeds."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"request accepted where a refusal was expected: {result!r}")


def _cluster_absent(mdb, name: str) -> bool:
    try:
        mdb.describe_clusters(ClusterName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFoundFault":
            return True
        raise
    return False


def _delete_cluster_if_made(ctx, mdb, name: str) -> None:
    """Remove a cluster an over-permissive target accepted, waiting until it is gone."""
    if _cluster_absent(mdb, name):
        return
    deadline = time.monotonic() + max(60.0, (ctx.time_left() or 1500.0) - 30.0)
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
    while not _cluster_absent(mdb, name):
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {name} still described when its cleanup ran out of time")
        time.sleep(2)


def _delete_subnet_group(mdb, name: str) -> None:
    try:
        mdb.delete_subnet_group(SubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "SubnetGroupNotFoundFault":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster refuses a SnapshotRetentionLimit one day past the 35-day maximum and makes no
    cluster, while the maximum itself passes the rule and is stopped only by the absent ACL.

    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/snapshots-automatic.html
    """
    mdb = ctx.client("memorydb")
    net = ctx.network()
    name = ctx.unique_name("sim2real-mdbkeep-").lower()
    labels = [{"Key": "sim2real", "Value": CHECK}]
    missing_acl = f"{name}-noacl"

    mdb.create_subnet_group(
        SubnetGroupName=name,
        Description="sim2real snapshot retention bound",
        SubnetIds=net.subnet_ids,
        Tags=labels,
    )
    ctx.on_cleanup(lambda n=name: _delete_subnet_group(mdb, n))
    ctx.on_cleanup(lambda n=name: _delete_cluster_if_made(ctx, mdb, n))

    def attempt(**extra):
        request = {
            "ClusterName": name,
            "NodeType": _NODE,
            "NumShards": 1,
            "NumReplicasPerShard": 0,
            "ACLName": missing_acl,
            "SubnetGroupName": name,
            "SecurityGroupIds": [net.security_group_id],
            "Tags": labels,
            **extra,
        }
        return lambda: mdb.create_cluster(**request)

    acl_stop = ("ACLNotFoundFault", f"ACL {missing_acl} not found")

    over = _MAX_RETENTION_DAYS + 1
    refused = _refused_with(attempt(SnapshotRetentionLimit=over))
    assert refused == (
        "InvalidParameterValueException",
        f"Invalid snapshot retention limit: {over}. Retention limit must be between 0 and "
        f"{_MAX_RETENTION_DAYS}.",
    ), f"SnapshotRetentionLimit={over} was answered {refused!r}"

    absent = _cluster_absent(mdb, name)
    assert absent, f"cluster {name} is described after the refused create"

    at_limit = _refused_with(attempt(SnapshotRetentionLimit=_MAX_RETENTION_DAYS))
    assert at_limit == acl_stop, (
        f"SnapshotRetentionLimit={_MAX_RETENTION_DAYS} was answered {at_limit!r}, not ACL-not-found"
    )
    disabled = _refused_with(attempt(SnapshotRetentionLimit=0))
    assert disabled == acl_stop, f"SnapshotRetentionLimit=0 was answered {disabled!r}, not ACL-not-found"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
