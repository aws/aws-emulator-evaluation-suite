"""snapshot-create-and-restore-roundtrip."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError, ConnectTimeoutError, EndpointConnectionError

from behavioral_harness import tags

CHECK = "snapshot-create-and-restore-roundtrip"
GROUP = "state-machine"
SERVICES = ["neptune-graph"]


@tags("axis:happy-path", "cap:c2", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """A snapshot of a graph holding one marker node reaches AVAILABLE and restores into a new AVAILABLE
    graph whose sourceSnapshotId is that snapshot and which still holds the one marker node."""
    ng = ctx.client("neptune-graph")
    graph_id = _create_available_graph(ctx, ng)

    _execute_query(ng, graph_id, "CREATE (:Marker {tag: $tag})", parameters={"tag": "snap-roundtrip"})
    numnodes = _poll_until(
        lambda: ng.get_graph_summary(graphIdentifier=graph_id, mode="BASIC")["graphSummary"].get("numNodes"),
        lambda c: c == 1,
        timeout_s=120,
        interval_s=5,
    )
    assert numnodes == 1, f"expected the written marker node to be reflected in the graph summary, got numNodes={numnodes!r}"

    snap_name = ctx.unique_name("sim2real-ngsnap-")
    snap = ng.create_graph_snapshot(
        graphIdentifier=graph_id, snapshotName=snap_name, tags={"sim2real-created-at": "create-time"}
    )
    snap_id = snap["id"]

    ctx.on_cleanup(lambda: _delete_snapshot(ng, snap_id))
    snap_status = _poll_until(
        lambda: ng.get_graph_snapshot(snapshotIdentifier=snap_id)["status"],
        lambda s: s in ("AVAILABLE", "FAILED"),
        timeout_s=1500,
        interval_s=15,
    )
    assert snap_status == "AVAILABLE", f"expected snapshot {snap_id} to reach AVAILABLE, got status={snap_status!r}"

    restored_name = ctx.unique_name("sim2real-ngrestore-")
    restored = ng.restore_graph_from_snapshot(
        snapshotIdentifier=snap_id,
        graphName=restored_name,
        provisionedMemory=16,
        replicaCount=0,
        deletionProtection=False,
        # A restored graph is private unless asked otherwise; the query below reaches it through
        # its own private graph endpoint.
        publicConnectivity=False,
        tags={"sim2real-created-at": "create-time"},
    )
    restored_id = restored["id"]

    ctx.on_cleanup(lambda: _delete_graph(ng, restored_id))
    restored_status = _poll_until(
        lambda: ng.get_graph(graphIdentifier=restored_id)["status"],
        lambda s: s in ("AVAILABLE", "FAILED"),
        timeout_s=1500,
        interval_s=15,
    )
    assert restored_status == "AVAILABLE", (
        f"expected graph {restored_id} restored from {snap_id} to reach AVAILABLE, got status={restored_status!r}"
    )
    _attach_private_endpoint(ctx, ng, restored_id)

    final = ng.get_graph(graphIdentifier=restored_id)
    assert final["sourceSnapshotId"] == snap_id, (
        f"expected restored graph {restored_id} to record sourceSnapshotId={snap_id!r}, got {final.get('sourceSnapshotId')!r}"
    )

    result = _execute_query(
        ng, restored_id, "MATCH (n:Marker {tag: $tag}) RETURN count(n) AS c", parameters={"tag": "snap-roundtrip"}
    )
    got_count = result["results"][0]["c"]
    assert got_count == 1, f"expected the marker node written before the snapshot to survive restore, got count={got_count!r}"


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=2.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"condition not met within {timeout_s}s (last={last!r})")
        time.sleep(interval_s)


def _execute_query(ng, graph_id, query_string, parameters=None):
    # The control plane reports the graph AVAILABLE before its data-plane query endpoint
    # (g-<id>.<region>.neptune-graph.amazonaws.com) is reachable, answering EndpointConnectionError or
    # a "not ready" AccessDeniedException after create/restore. Bounded retry, not a sleep before the
    # call, so a target where the endpoint never comes up still fails loudly.
    kwargs = {"graphIdentifier": graph_id, "queryString": query_string, "language": "OPEN_CYPHER"}
    if parameters is not None:
        kwargs["parameters"] = parameters
    deadline = time.monotonic() + 600.0
    while True:
        try:
            resp = ng.execute_query(**kwargs)
            break
        except (EndpointConnectionError, ConnectTimeoutError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(2)
        except ClientError as exc:
            # A just-restored graph also answers AccessDeniedException "... not publicly
            # accessible or not ready" until its endpoint is up.
            err = exc.response["Error"]
            if err["Code"] != "AccessDeniedException" or "not ready" not in err.get("Message", ""):
                raise
            if time.monotonic() >= deadline:
                raise
            time.sleep(2)
    return json.loads(resp["payload"].read())


_BUSY = ("CREATING", "UPDATING", "DELETING", "RESETTING", "STARTING", "STOPPING", "SNAPSHOTTING", "IMPORTING")


def _graph_status(ng, graph_id):
    try:
        return ng.get_graph(graphIdentifier=graph_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _delete_graph(ng, graph_id) -> None:
    """Wait for the graph to settle, delete it without a final snapshot, and wait for it to go."""
    status = _poll_until(lambda: _graph_status(ng, graph_id), lambda s: s not in _BUSY or s == "DELETING", timeout_s=1500, interval_s=15)
    if status == "GONE":
        return
    if status != "DELETING":
        ng.delete_graph(graphIdentifier=graph_id, skipSnapshot=True)
    _poll_until(lambda: _graph_status(ng, graph_id), lambda s: s == "GONE", timeout_s=1500, interval_s=15)


def _delete_snapshot(ng, snap_id) -> None:
    try:
        ng.delete_graph_snapshot(snapshotIdentifier=snap_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _create_available_graph(ctx, ng, *, provisioned_memory=16, deletion_protection=False, replica_count=0, name=None):
    graph_name = name or ctx.unique_name("sim2real-ng-")
    resp = ng.create_graph(
        graphName=graph_name,
        provisionedMemory=provisioned_memory,
        deletionProtection=deletion_protection,
        replicaCount=replica_count,
        publicConnectivity=False,
        tags={"sim2real-created-at": "create-time"},
    )
    graph_id = resp["id"]

    ctx.on_cleanup(lambda: _delete_graph(ng, graph_id))
    status = _poll_until(
        lambda: ng.get_graph(graphIdentifier=graph_id)["status"],
        lambda s: s in ("AVAILABLE", "FAILED"),
        timeout_s=1500,
        interval_s=15,
    )
    if status != "AVAILABLE":
        raise AssertionError(f"graph {graph_id} did not reach AVAILABLE (status={status})")
    _attach_private_endpoint(ctx, ng, graph_id)
    return graph_id


#: One deadline shared by the private endpoint's and its security group's deletes.
_ENDPOINT_TEARDOWN_S = 420.0


def _attach_private_endpoint(ctx, ng, graph_id):
    """Attach a private graph endpoint to graph_id in the network's private subnets and wait until
    it is AVAILABLE: a graph without public connectivity answers data-plane calls only through it.
    Its security group admits tcp/443 from ctx.private_ingress only."""
    ec2 = ctx.client("ec2")
    net = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-ngep-"),
        Description="neptune-graph private endpoint",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real:managed", "Value": "true"}]}],
    )["GroupId"]
    deadline: list[float] = []

    def _expired() -> bool:
        if not deadline:
            deadline.append(time.monotonic() + _ENDPOINT_TEARDOWN_S)
        return time.monotonic() >= deadline[0]

    def _delete_group() -> None:
        # The endpoint's network interfaces hold the group for a while after the endpoint is gone.
        while True:
            try:
                ec2.delete_security_group(GroupId=sg_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "InvalidGroup.NotFound":
                    return
                if code != "DependencyViolation" or _expired():
                    raise
            time.sleep(2)

    def _delete_endpoint() -> None:
        # Delete answers ConflictException while the endpoint is still changing state; the
        # endpoint is gone once delete or get answers ResourceNotFoundException.
        while True:
            try:
                ng.delete_private_graph_endpoint(graphIdentifier=graph_id, vpcId=net.vpc_id)
                ng.get_private_graph_endpoint(graphIdentifier=graph_id, vpcId=net.vpc_id)
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ConflictException":
                    raise
            if _expired():
                raise TimeoutError(f"private graph endpoint of {graph_id} still present after {_ENDPOINT_TEARDOWN_S}s")
            time.sleep(2)

    ctx.on_cleanup(_delete_group)
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(443)])
    ng.create_private_graph_endpoint(
        graphIdentifier=graph_id, vpcId=net.vpc_id, subnetIds=net.private_subnet_ids, vpcSecurityGroupIds=[sg_id]
    )
    ctx.on_cleanup(_delete_endpoint)
    left = ctx.time_left()
    wait_s = 900.0 if left is None else min(900.0, left)
    until = time.monotonic() + wait_s
    status = None
    while time.monotonic() < until:
        status = ng.get_private_graph_endpoint(graphIdentifier=graph_id, vpcId=net.vpc_id)["status"]
        if status in ("AVAILABLE", "FAILED"):
            break
        time.sleep(2)
    if status != "AVAILABLE":
        raise AssertionError(f"private graph endpoint of {graph_id} did not reach AVAILABLE (status={status})")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
