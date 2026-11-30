"""gremlin-explain-malformed-traversal-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gremlin-explain-malformed-traversal-rejected"
GROUP = "rejected-requests"
SERVICES = ["neptunedata"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """ExecuteGremlinExplainQuery refuses an unparsable traversal with MalformedQueryException and the
    parser's exact position, while explaining the well-formed write returns its plan and, like the
    refusal, adds no vertex; only executing the write does."""
    host, port = _neptune_endpoint(ctx)
    graph = ctx.client("neptunedata", endpoint_url=ctx.endpoint_url(f"{host}:{port}"))
    label = ctx.unique_name("sim2real_explain_").replace("-", "_")

    broken = f"g.addV('{label}').has((("
    stop = len(f"g.addV('{label}').has(")
    code, message = _refusal(lambda: graph.execute_gremlin_explain_query(gremlinQuery=broken))
    expected = (
        "Failed to interpret Gremlin query: Query parsing failed at line 1, character position at "
        f"{stop}, error message : no viable alternative at input '{broken[:stop + 1]}'"
    )
    assert (code, message) == ("MalformedQueryException", expected), (
        f"expected MalformedQueryException with {expected!r}, got {code!r} with {message!r}"
    )
    assert _count(graph, label) == 0, "the refused explain left a vertex under its label"

    # Legal neighbour: the same write, well formed, is explained but not run.
    good = f"g.addV('{label}')"
    plan = graph.execute_gremlin_explain_query(gremlinQuery=good)["output"].read().decode()
    assert f"Query String\n============\n{good}\n" in plan, (
        f"explain output does not echo the explained traversal under Query String: {plan[:400]!r}"
    )
    assert "Neptune steps:" in plan, f"explain output carries no converted Neptune steps: {plan[:400]!r}"
    assert _count(graph, label) == 0, "explaining addV created a vertex; explain must not run the write"

    graph.execute_gremlin_query(gremlinQuery=good)
    after = _count(graph, label)
    assert after == 1, f"executing the explained addV should leave one vertex, counted {after!r}"


def _refusal(call):
    """The (code, message) a call is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _count(graph, label) -> int:
    """Vertices carrying the label, read with an executed count traversal."""
    result = graph.execute_gremlin_query(gremlinQuery=f"g.V().hasLabel('{label}').count()")["result"]
    values = result["data"]
    if isinstance(values, dict):
        values = values["@value"]
    assert isinstance(values, list) and len(values) == 1, f"count traversal returned {result!r}"
    value = values[0]
    return int(value["@value"] if isinstance(value, dict) else value)


def _neptune_endpoint(ctx):
    """Own a one-instance burstable Neptune cluster in the private subnets; return host and port."""
    neptune = ctx.client("neptune")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-behav-ndx-")
    group, writer = f"{name}-subnets", f"{name}-w"
    labels = [{"Key": "sim2real", "Value": CHECK}]
    sg = ec2.create_security_group(
        GroupName=f"{name}-sg", Description="sim2real graph check", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": labels}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _until_gone(lambda: ec2.delete_security_group(GroupId=sg),
                                       lambda: ec2.describe_security_groups(GroupIds=[sg]),
                                       "InvalidGroup.NotFound", "DependencyViolation"))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[ctx.private_ingress(8182)])
    neptune.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real graph check",
                                   SubnetIds=net.private_subnet_ids, Tags=labels)
    ctx.on_cleanup(lambda: _until_gone(lambda: neptune.delete_db_subnet_group(DBSubnetGroupName=group),
                                       lambda: neptune.describe_db_subnet_groups(DBSubnetGroupName=group),
                                       "DBSubnetGroupNotFoundFault", "InvalidDBSubnetGroupStateFault"))
    neptune.create_db_cluster(DBClusterIdentifier=name, Engine="neptune", DBSubnetGroupName=group,
                              VpcSecurityGroupIds=[sg], EnableIAMDatabaseAuthentication=True,
                              StorageEncrypted=True, DeletionProtection=False, Tags=labels)
    ctx.on_cleanup(lambda: _until_gone(
        lambda: neptune.delete_db_cluster(DBClusterIdentifier=name, SkipFinalSnapshot=True),
        lambda: neptune.describe_db_clusters(DBClusterIdentifier=name),
        "DBClusterNotFoundFault", "InvalidDBClusterStateFault"))
    neptune.create_db_instance(DBInstanceIdentifier=writer, DBInstanceClass="db.t4g.medium", Engine="neptune",
                               DBClusterIdentifier=name, PubliclyAccessible=False, Tags=labels)
    ctx.on_cleanup(lambda: _until_gone(
        lambda: neptune.delete_db_instance(DBInstanceIdentifier=writer, SkipFinalSnapshot=True),
        lambda: neptune.describe_db_instances(DBInstanceIdentifier=writer),
        "DBInstanceNotFound", "InvalidDBInstanceState"))
    # A new instance takes many minutes to become available.
    deadline = time.monotonic() + 1500
    while True:
        state = neptune.describe_db_instances(DBInstanceIdentifier=writer)["DBInstances"][0]["DBInstanceStatus"]
        if state == "available":
            break
        assert time.monotonic() < deadline, f"writer instance never became available, last {state!r}"
        time.sleep(2)
    cluster = neptune.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0]
    return cluster["Endpoint"], cluster["Port"]


def _until_gone(delete, describe, gone_code, busy_code):
    """Delete once, then read until the resource's not-found code; any other error raises."""
    deadline = time.monotonic() + 1500
    sent = False
    while True:
        try:
            if not sent:
                delete()
                sent = True
            describe()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone_code:
                return
            if code != busy_code:
                raise
        if time.monotonic() > deadline:
            raise TimeoutError(f"still present after its delete (last read before {gone_code})")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
