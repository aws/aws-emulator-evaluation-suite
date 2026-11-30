"""propertygraph-statistics-on-burstable-instance-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "propertygraph-statistics-on-burstable-instance-rejected"
GROUP = "rejected-requests"
SERVICES = ["neptunedata"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """On a T4g instance, where Neptune disables statistics generation, GetPropertygraphStatistics and
    a ManagePropertygraphStatistics refresh are refused with BadRequestException naming the disabled
    route, the refresh generates nothing, and the same endpoint still serves graph reads and writes.

    Reference: https://docs.aws.amazon.com/neptune/latest/userguide/neptune-dfe-statistics.html
    """
    host, port = _neptune_endpoint(ctx)
    graph = ctx.client("neptunedata", endpoint_url=ctx.endpoint_url(f"{host}:{port}"))
    label = ctx.unique_name("sim2real_stats_").replace("-", "_")

    # Positive control: the instance answers data-plane traffic on the same endpoint.
    graph.execute_gremlin_query(gremlinQuery=f"g.addV('{label}')")
    counted = _count(graph, label)
    assert counted == 1, f"the endpoint did not persist the control vertex, counted {counted!r}"

    disabled = ("BadRequestException", "Statistics is disabled: /propertygraph/statistics")
    got = _refusal(lambda: graph.get_propertygraph_statistics())
    assert got == disabled, f"GetPropertygraphStatistics: expected {disabled!r}, got {got!r}"

    got = _refusal(lambda: graph.manage_propertygraph_statistics(mode="refresh"))
    assert got == disabled, f"ManagePropertygraphStatistics refresh: expected {disabled!r}, got {got!r}"

    # The refused refresh produced no statistics: the read is still refused the same way.
    got = _refusal(lambda: graph.get_propertygraph_statistics())
    assert got == disabled, f"GetPropertygraphStatistics after refresh: expected {disabled!r}, got {got!r}"
    counted = _count(graph, label)
    assert counted == 1, f"the graph changed across the refused calls, counted {counted!r}"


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
