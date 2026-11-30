"""neptune-graph-query-cancel-transitions-state."""
from __future__ import annotations

import threading
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "neptune-graph-query-cancel-transitions-state"
GROUP = "state"
SERVICES = ["neptune-graph"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """CancelQuery on a RUNNING query makes GetQuery reject the cancelled queryId with ValidationException
    and the exact message."""
    ng = ctx.client("neptune-graph")
    graph_id = _create_available_graph(ctx, ng)

    # A purely computational openCypher query over 10^12 rows: it cannot finish within this check's
    # budget, so it is still RUNNING whenever ListQueries looks and only CancelQuery ends it.
    heavy_query = "UNWIND range(1, 1000000) AS a UNWIND range(1, 1000000) AS b RETURN count(*) AS c"

    def _fire_and_forget():
        try:
            ng.execute_query(graphIdentifier=graph_id, queryString=heavy_query, language="OPEN_CYPHER")
        except ClientError:
            pass

    thread = threading.Thread(target=_fire_and_forget, daemon=True)
    thread.start()
    try:
        running = _poll_until(
            lambda: _find_running_query(ng, graph_id, heavy_query),
            lambda found: found is not None,
            timeout_s=_budget_s(ctx, 45),
            interval_s=0.5,
        )
        query_id = running["id"]

        ng.cancel_query(graphIdentifier=graph_id, queryId=query_id)

        # A cancelled queryId comes back as ValidationException ("Supplied
        # queryId ... is invalid"), not ResourceNotFoundException -- GetQuery only resolves ids of
        # queries it still tracks as live.
        final_code, final_msg = _poll_until(
            lambda: _error(lambda: ng.get_query(graphIdentifier=graph_id, queryId=query_id), poll=True),
            lambda r: r[0] == "ValidationException",
            timeout_s=_budget_s(ctx, 60),
            interval_s=2,
        )
        assert final_code == "ValidationException", (
            f"expected GetQuery for a cancelled queryId to raise ValidationException, got {final_code!r}"
        )

        expected = f"Supplied queryId {query_id} is invalid"
        assert final_msg == expected, f"expected message {expected!r}, got {final_msg!r}"
    finally:
        thread.join(timeout=10)


# ===== helpers =====
def _budget_s(ctx, cap_s):
    """A wait's timeout, bounded by the runner's remaining time so the wait fails with its own message."""
    left = ctx.time_left()
    return max(1.0, min(cap_s, (cap_s if left is None else left) - 5.0))


def _find_running_query(ng, graph_id, needle):
    resp = ng.list_queries(graphIdentifier=graph_id, maxResults=10, state="RUNNING")
    for q in resp.get("queries", []):
        if needle[:60] in q.get("queryString", ""):
            return q
    return None


def _error(fn, *, poll=False):
    """Return the (code, message) of the ClientError fn() raises. A success raises AssertionError;
    with poll=True it returns a sentinel no error code can equal, so a poll keeps waiting."""
    try:
        result = fn()
    except ClientError as e:
        err = e.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    if poll:
        return "<call succeeded>", None
    raise AssertionError(f"expected the call to fail, but it succeeded and returned {result!r}")


def _poll_until(probe, predicate, timeout_s=900.0, interval_s=15.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s; last={last!r}")


def _create_available_graph(ctx, ng, memory=16, deletion_protection=False):
    name = ctx.unique_name("sim2real-ng-")
    graph_id = ng.create_graph(
        graphName=name,
        provisionedMemory=memory,
        deletionProtection=deletion_protection,
        publicConnectivity=False,
        tags={"sim2real-owner": "behavioral-check"},
    )["id"]

    def _cleanup():
        def _settle(timeout_s):
            return _poll_until(
                lambda: ng.get_graph(graphIdentifier=graph_id),
                lambda g: g["status"] in ("AVAILABLE", "FAILED", "STOPPED"),
                timeout_s=timeout_s,
                interval_s=2,
            )

        try:
            if _settle(900).get("deletionProtection"):
                ng.update_graph(graphIdentifier=graph_id, deletionProtection=False)
                _settle(120)
            ng.delete_graph(graphIdentifier=graph_id, skipSnapshot=True)
        except ClientError as e:
            if e.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_cleanup)
    status = _poll_until(
        lambda: ng.get_graph(graphIdentifier=graph_id)["status"],
        lambda s: s in ("AVAILABLE", "FAILED"),
        timeout_s=900,
        interval_s=15,
    )
    if status != "AVAILABLE":
        raise AssertionError(f"graph {graph_id} did not reach AVAILABLE, got {status}")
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
