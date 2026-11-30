"""neptune-graph-execute-query-parameterized-binding."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError, ConnectTimeoutError, EndpointConnectionError

from behavioral_harness import tags

CHECK = "neptune-graph-execute-query-parameterized-binding"
GROUP = "query"
SERVICES = ["neptune-graph"]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """ExecuteQuery binds parameters as data: a node created with $name and $age matches only its own values,
    and a name holding a quote (O'Brien) is stored and matched intact without disturbing the first node."""
    ng = ctx.client("neptune-graph")
    # ExecuteQuery answers an SDK retry with UnprocessableException ("Retry for SDK query requests is
    # suppressed"), so queries go through a client that sends each request once.
    ngq = ctx.client("neptune-graph", config=Config(retries={"total_max_attempts": 1}))
    graph_id = _create_available_graph(ctx, ng)

    _run_query(
        ngq,
        graph_id,
        "CREATE (p:Person {name: $name, age: $age})",
        parameters={"name": "Bob", "age": 25},
    )

    bound_match = _run_query(
        ngq,
        graph_id,
        "MATCH (p:Person {name: $name, age: $age}) RETURN p.name AS name, p.age AS age",
        parameters={"name": "Bob", "age": 25},
    )
    assert len(bound_match["results"]) == 1, bound_match
    assert bound_match["results"][0] == {"name": "Bob", "age": 25}, bound_match

    mismatched = _run_query(
        ngq,
        graph_id,
        "MATCH (p:Person {name: $name, age: $age}) RETURN p",
        parameters={"name": "Bob", "age": 99},
    )
    assert mismatched["results"] == [], mismatched

    # A value containing the openCypher string-literal delimiter is the case a naive
    # implementation that string-formats parameters into the query text (rather than
    # binding them) gets wrong: it either raises a syntax error or splices the tail of
    # the value in as query text. Real binding must treat it as opaque data.
    _run_query(
        ngq,
        graph_id,
        "CREATE (p:Person {name: $name, age: $age})",
        parameters={"name": "O'Brien", "age": 40},
    )

    quoted_match = _run_query(
        ngq,
        graph_id,
        "MATCH (p:Person {name: $name}) RETURN p.name AS name, p.age AS age",
        parameters={"name": "O'Brien"},
    )
    assert len(quoted_match["results"]) == 1, quoted_match
    assert quoted_match["results"][0] == {"name": "O'Brien", "age": 40}, quoted_match

    bob_unaffected = _run_query(
        ngq,
        graph_id,
        "MATCH (p:Person {name: $name, age: $age}) RETURN p.name AS name, p.age AS age",
        parameters={"name": "Bob", "age": 25},
    )
    assert len(bob_unaffected["results"]) == 1, bob_unaffected
    assert bob_unaffected["results"][0] == {"name": "Bob", "age": 25}, bob_unaffected


# ===== helpers =====
def _run_query(ng, graph_id, query_string, parameters=None):
    kwargs = {"graphIdentifier": graph_id, "queryString": query_string, "language": "OPEN_CYPHER"}
    if parameters is not None:
        kwargs["parameters"] = parameters
    # A request that never reached the graph (no connection made) is resubmitted for up to 60 s.
    deadline = time.monotonic() + 60.0
    while True:
        try:
            resp = ng.execute_query(**kwargs)
            break
        except (EndpointConnectionError, ConnectTimeoutError):
            if time.monotonic() >= deadline:
                raise
        time.sleep(2)
    return json.loads(resp["payload"].read())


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
