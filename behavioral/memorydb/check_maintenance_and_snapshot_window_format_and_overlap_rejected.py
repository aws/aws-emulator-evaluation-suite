"""maintenance-and-snapshot-window-format-and-overlap-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maintenance-and-snapshot-window-format-and-overlap-rejected"
GROUP = "cluster-create-rules"
SERVICES = ["memorydb"]

_NODE = "db.t4g.small"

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
    """CreateCluster refuses a malformed maintenance window, a malformed snapshot window and two
    windows that overlap, making no cluster; well-formed disjoint windows reach the ACL lookup.

    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/snapshots-automatic.html
    """
    mdb = ctx.client("memorydb")
    net = ctx.network()
    name = ctx.unique_name("sim2real-mdbwin-").lower()
    labels = [{"Key": "sim2real", "Value": CHECK}]
    missing_acl = f"{name}-noacl"

    mdb.create_subnet_group(
        SubnetGroupName=name,
        Description="sim2real cluster window rules",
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

    weekly = "sun:05:00-sun:06:00"
    daily_clash = "05:00-06:00"
    daily_clear = "08:00-09:00"

    bad_weekly = _refused_with(attempt(MaintenanceWindow="sunday-early", SnapshotWindow=daily_clear))
    assert bad_weekly == (
        "InvalidParameterValueException",
        "Invalid maintenance window format. Should be specified as a range ddd:hh24:mi-ddd:hh24:mi "
        "(24H Clock UTC). Example: Sun:23:15-Mon:03:15",
    ), f"MaintenanceWindow 'sunday-early' was answered {bad_weekly!r}"

    bad_daily = _refused_with(attempt(MaintenanceWindow=weekly, SnapshotWindow="eight-to-nine"))
    assert bad_daily == (
        "InvalidParameterValueException",
        "Invalid backup window format. Should be specified as a range hh24:mi-hh24:mi "
        "(24H Clock UTC). Example: 03:15-08:15",
    ), f"SnapshotWindow 'eight-to-nine' was answered {bad_daily!r}"

    clash = _refused_with(attempt(MaintenanceWindow=weekly, SnapshotWindow=daily_clash))
    assert clash == (
        "InvalidParameterValueException",
        "The snapshot window and maintenance window must not overlap.",
    ), f"windows {weekly!r} and {daily_clash!r} were answered {clash!r}"

    absent = _cluster_absent(mdb, name)
    assert absent, f"cluster {name} is described after three refused creates"

    disjoint = _refused_with(attempt(MaintenanceWindow=weekly, SnapshotWindow=daily_clear))
    assert disjoint == acl_stop, (
        f"windows {weekly!r} and {daily_clear!r} were answered {disjoint!r}, not ACL-not-found"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
