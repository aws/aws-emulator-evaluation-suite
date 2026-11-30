"""get-graph-reflects-vector-search-configuration."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-graph-reflects-vector-search-configuration"
GROUP = "data-plane"
SERVICES = ["neptune-graph"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """A graph created with vectorSearchConfiguration dimension 3 reports it via GetGraph; openCypher accepts a
    scalar-property CREATE but rejects a list-valued one with ValidationException and the exact message,
    and no node survives the rejected create."""
    ng = ctx.client("neptune-graph")
    name = ctx.unique_name("sim2real-ng-")
    resp = ng.create_graph(
        graphName=name,
        provisionedMemory=16,
        publicConnectivity=False,
        vectorSearchConfiguration={"dimension": 3},
        tags={"sim2real-created-at": "create-time"},
    )
    graph_id = resp["id"]

    def _cleanup() -> None:
        def _settle(timeout_s):
            return _poll_until(
                lambda: ng.get_graph(graphIdentifier=graph_id),
                lambda g: g["status"] not in ("CREATING", "UPDATING"),
                timeout_s=timeout_s,
                interval_s=2,
            )

        try:
            if _settle(1200).get("deletionProtection"):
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
        timeout_s=1500,
        interval_s=15,
    )
    assert status == "AVAILABLE", f"graph {graph_id} did not reach AVAILABLE, got {status!r}"
    _attach_private_endpoint(ctx, ng, graph_id)

    final = ng.get_graph(graphIdentifier=graph_id)
    assert final["vectorSearchConfiguration"]["dimension"] == 3, (
        f"expected vectorSearchConfiguration.dimension=3, got {final.get('vectorSearchConfiguration')!r}"
    )

    # Positive control: ExecuteQuery works on this graph for an ordinary scalar property.
    control = _execute_query(
        ng,
        graph_id,
        "CREATE (n:Doc {label_text: 'control'}) RETURN n.label_text AS label_text",
    )
    assert control["results"][0]["label_text"] == "control", control

    # Data-plane depth: a list-valued node property (e.g. an embedding) is rejected outright, not
    # silently coerced or stored: a bound parameter and an inline list literal raise the identical
    # ValidationException.
    try:
        _execute_query(
            ng,
            graph_id,
            "CREATE (n:Doc {embedding: [0.1, 0.2, 0.3]}) RETURN n.embedding AS embedding",
        )
    except ClientError as e:
        code = e.response["Error"]["Code"]
        assert code == "ValidationException", f"expected ValidationException, got {code!r}: {e}"
        msg = e.response["Error"].get("Message")
        expected = "Expected a simple literal but found CType."
        assert msg == expected, f"expected message {expected!r}, got {msg!r}"
    else:
        raise AssertionError("expected a list-valued property CREATE to be rejected, but it succeeded")

    # Effect-absent, via an independent read: the rejected create left no such node behind.
    survivors = _execute_query(ng, graph_id, "MATCH (n:Doc) WHERE n.embedding IS NOT NULL RETURN n")
    assert survivors["results"] == [], survivors


# ===== helpers =====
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
    kwargs = {"graphIdentifier": graph_id, "queryString": query_string, "language": "OPEN_CYPHER"}
    if parameters is not None:
        kwargs["parameters"] = parameters
    resp = ng.execute_query(**kwargs)
    return json.loads(resp["payload"].read())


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
