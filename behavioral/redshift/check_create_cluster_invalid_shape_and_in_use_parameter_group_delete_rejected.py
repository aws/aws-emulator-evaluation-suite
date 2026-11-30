"""create-cluster-invalid-shape-and-in-use-parameter-group-delete-rejected."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "create-cluster-invalid-shape-and-in-use-parameter-group-delete-rejected"
GROUP = "cluster-validation"
SERVICES = ["redshift"]

#: A single-node RA3 cluster measured available in about 2 min and gone in about 3; this is the
#: ceiling to FAIL at, and declaring it > 300 s lifts the suite's teardown budget to match.
_CLUSTER_DEADLINE_S = 900
_NODE_TYPES = ("ra3.large", "ra3.xlplus", "dc2.large")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster refuses each request with one broken field (exact code, no cluster left) and
    accepts the valid one; deleting the live cluster's parameter group is
    InvalidClusterParameterGroupState, and the group survives until the cluster is gone.
    """
    rs = ctx.client("redshift")
    tok = ctx.unique_name("sim2real-rshealth-")
    group, cluster = f"{tok}-pg", f"{tok}-global"
    rs.create_cluster_parameter_group(ParameterGroupName=group, ParameterGroupFamily="redshift-1.0",
                                      Description="Parameter group for Redshift clusters")
    ctx.on_cleanup(lambda: _delete_group_quietly(rs, group))
    valid = dict(ClusterIdentifier=cluster, ClusterType="single-node", NodeType=_node_type(rs),
                 DBName="quartzdb", MasterUsername="quartz_etl", MasterUserPassword="TestPassw0rd123",
                 ClusterParameterGroupName=group, Encrypted=True, PubliclyAccessible=False,
                 AutomatedSnapshotRetentionPeriod=1, MaintenanceTrackName="trailing",
                 PreferredMaintenanceWindow="wed:04:00-wed:04:30")
    broken = {
        "single-node with 2 nodes": ({"NumberOfNodes": 2}, (
            "InvalidParameterValue",
            "Number of nodes must be 1 or not be supplied for cluster type single-node.")),
        "multi-node with 1 node": ({"ClusterType": "multi-node", "NumberOfNodes": 1}, (
            "InvalidParameterValue",
            "Number of nodes for cluster type multi-node must be greater than or equal to 2.")),
        "missing parameter group": ({"ClusterParameterGroupName": f"{tok}-nosuch-pg"}, (
            "ClusterParameterGroupNotFound", f"ClusterParameterGroup not found: {tok}-nosuch-pg")),
        "10-minute maintenance window": ({"PreferredMaintenanceWindow": "wed:04:00-wed:04:10"}, (
            "InvalidParameterValue", "Maintenance window must be at least 30minutes.")),
        "unknown maintenance track": ({"MaintenanceTrackName": "nosuch"}, (
            "InvalidClusterTrack", "Invalid cluster track: nosuch.")),
    }
    ctx.on_cleanup(lambda: _delete_cluster_net(rs, cluster))  # BEFORE any create attempt
    got = {label: _error(lambda o=override: rs.create_cluster(**{**valid, **o}))
           for label, (override, _) in broken.items()}
    want = {label: error for label, (_, error) in broken.items()}
    assert got == want, f"the broken creates returned {got!r}, expected {want!r}"
    left = _error(lambda: rs.describe_clusters(ClusterIdentifier=cluster))
    absent = ("ClusterNotFound", f"Cluster {cluster} not found.")
    assert left == absent, f"no refused create may leave a cluster behind: expected {absent!r}, got {left!r}"

    created = rs.create_cluster(**valid)["Cluster"]
    assert (created["ClusterIdentifier"], created["ClusterStatus"]) == (cluster, "creating"), (
        f"the valid request should be accepted and start creating, got "
        f"{(created['ClusterIdentifier'], created['ClusterStatus'])!r}"
    )
    code = _error(lambda: rs.delete_cluster_parameter_group(ParameterGroupName=group))
    in_use = ("InvalidClusterParameterGroupState",
              f"One or more Clusters are still members of this parameter group {group}, so the group "
              f"cannot be deleted")
    assert code == in_use, (
        f"deleting the parameter group of a live cluster should be {in_use!r}, got {code!r}"
    )
    still = rs.describe_cluster_parameter_groups(ParameterGroupName=group)["ParameterGroups"]
    assert [g["ParameterGroupName"] for g in still] == [group], f"the group must survive: {still!r}"

    assert _delete_cluster(rs, cluster) == "gone", f"{cluster} did not finish deleting"
    rs.delete_cluster_parameter_group(ParameterGroupName=group)
    gone = _error(lambda: rs.describe_cluster_parameter_groups(ParameterGroupName=group))
    want_gone = ("ClusterParameterGroupNotFound", f"ClusterParameterGroup {group} not found.")
    assert gone == want_gone, (
        f"once the cluster is gone the group deletes, then describes as not found: expected "
        f"{want_gone!r}, got {gone!r}"
    )


def _node_type(rs) -> str:
    offered, marker = set(), None
    while True:
        resp = rs.describe_orderable_cluster_options(**({"Marker": marker} if marker else {}))
        offered |= {o["NodeType"] for o in resp["OrderableClusterOptions"]
                    if o.get("ClusterType") == "single-node"}
        marker = resp.get("Marker")
        if not marker:
            break
    chosen = next((t for t in _NODE_TYPES if t in offered), None)
    assert chosen, f"none of {_NODE_TYPES!r} is orderable single-node here; offered {sorted(offered)!r}"
    return chosen


def _cluster(rs, cluster: str) -> dict:
    found = rs.describe_clusters(ClusterIdentifier=cluster)["Clusters"]
    assert len(found) == 1, f"{cluster!r} should describe exactly once, got {found!r}"
    return found[0]


def _delete_cluster(rs, cluster: str) -> str:
    """Request the delete (retrying the documented refusal while the cluster is still busy), then
    poll to ClusterNotFound. Returns "gone" or the last status seen."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _CLUSTER_DEADLINE_S
    while True:
        try:
            rs.delete_cluster(ClusterIdentifier=cluster, SkipFinalClusterSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFound":
                return "gone"
            if code != "InvalidClusterState" or time.monotonic() >= deadline:
                raise
        time.sleep(2)
    last = None
    while time.monotonic() < deadline:
        try:
            last = rs.describe_clusters(ClusterIdentifier=cluster)["Clusters"][0]["ClusterStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ClusterNotFound":
                return "gone"
            raise
        time.sleep(2)
    return str(last)


def _delete_cluster_net(rs, cluster: str) -> None:
    """Cleanup: raise if the cluster does not finish deleting, so a leak is reported."""
    left = _delete_cluster(rs, cluster)
    if left != "gone":
        raise AssertionError(f"cluster {cluster} still {left!r}")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _delete_group_quietly(rs, group: str) -> None:
    """The cleanup slot: the happy path already deleted the group, so not-found is success."""
    from botocore.exceptions import ClientError

    try:
        rs.delete_cluster_parameter_group(ParameterGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ClusterParameterGroupNotFound":
            raise


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
