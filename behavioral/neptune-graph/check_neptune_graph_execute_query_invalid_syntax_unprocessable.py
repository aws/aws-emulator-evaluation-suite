"""neptune-graph-execute-query-invalid-syntax-unprocessable."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "neptune-graph-execute-query-invalid-syntax-unprocessable"
GROUP = "error-semantics"
SERVICES = ["neptune-graph"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """A malformed openCypher query fails ExecuteQuery with ValidationException and the exact message, while
    a valid query on the same graph returns one row {one: 1}."""
    ng = ctx.client("neptune-graph")
    # ExecuteQuery answers an SDK retry with UnprocessableException ("Retry for SDK query requests is
    # suppressed"), so queries go through a client that sends each request once.
    ngq = ctx.client("neptune-graph", config=Config(retries={"total_max_attempts": 1}))
    graph_id = _create_available_graph(ctx, ng)

    # Missing closing parenthesis: a genuine openCypher syntax error.
    broken_query = "MATCH (n RETURN n"
    code, msg = _error(
        lambda: ngq.execute_query(graphIdentifier=graph_id, queryString=broken_query, language="OPEN_CYPHER")
    )
    assert code == "ValidationException", f"expected ValidationException, got {code!r}"
    expected = (
        "Invalid input 'R': expected whitespace, comment, COPY, node labels, a property map, ')', "
        "MapLiteral or a relationship pattern (line 1, column 10 (offset: 9))"
    )
    assert msg == expected, f"expected message {expected!r}, got {msg!r}"

    # The graph itself must be unaffected and still usable (positive control).
    data = _run_query(ngq, graph_id, "RETURN 1 AS one")
    assert data["results"] == [{"one": 1}], f"expected [{{'one': 1}}], got {data!r}"


# ===== helpers =====
def _run_query(ng, graph_id, query_string, parameters=None):
    kwargs = {"graphIdentifier": graph_id, "queryString": query_string, "language": "OPEN_CYPHER"}
    if parameters is not None:
        kwargs["parameters"] = parameters
    resp = ng.execute_query(**kwargs)
    return json.loads(resp["payload"].read())


def _error(fn):
    """Call fn(); return its botocore error (code, message). An unexpected success raises, because
    accepting input AWS refuses must be reported as such, not as an error-code mismatch."""
    try:
        result = fn()
    except ClientError as e:
        err = e.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"real AWS rejects this call, but it SUCCEEDED and returned {result!r}")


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
        tags={"sim2real-created-at": "create-time"},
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
