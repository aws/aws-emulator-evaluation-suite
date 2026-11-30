"""opencypher-explain-update-query-refused-graph-unchanged."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "opencypher-explain-update-query-refused-graph-unchanged"
GROUP = "explain-limits"
SERVICES = ["neptunedata"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """openCypher explain refuses an update query with UnsupportedOperationException and writes
    nothing, while static explain of the same label's read query returns the static operator table
    (ID, Out #1, Out #2, Name, Arguments, Mode) led by SolutionInjection.

    Reference: https://docs.aws.amazon.com/neptune/latest/userguide/access-graph-opencypher-explain.html
    """
    graph = _graph_client(ctx)
    label = f"Ex{uuid.uuid4().hex[:12]}"

    plan = graph.execute_open_cypher_explain_query(
        openCypherQuery=f"MATCH (v:{label}) RETURN v", explainMode="static"
    )["results"].read().decode("utf-8")
    rows = [
        [cell.strip() for cell in line.strip().strip("\u2551").split("\u2502")]
        for line in plan.splitlines()
        if line.strip().startswith("\u2551")
    ]
    assert len(rows) >= 2, f"static explain of a read query returned no operator table: {plan[:300]!r}"
    assert rows[0] == ["ID", "Out #1", "Out #2", "Name", "Arguments", "Mode"], (
        f"static explain table header was {rows[0]!r}"
    )
    assert rows[1][0] == "0" and rows[1][3] == "SolutionInjection", (
        f"static explain first operator row was {rows[1]!r}"
    )

    status, code, message = _refusal(lambda: graph.execute_open_cypher_explain_query(
        openCypherQuery=f"CREATE (v:{label} {{seq: 1}}) RETURN v", explainMode="static"
    ))
    assert code == "UnsupportedOperationException", f"update-query explain answered code {code!r}"
    assert message == "EXPLAIN is not supported for update queries", f"message was {message!r}"
    assert status == 400, f"update-query explain answered HTTP {status!r}"

    counted = graph.execute_open_cypher_query(
        openCypherQuery=f"MATCH (v:{label}) RETURN count(v) AS total"
    )["results"]
    assert counted == [{"total": 0}], f"the refused explain left vertices behind: {counted!r}"


def _refusal(call):
    """(HTTP status, code, message) of the ClientError call() raises; success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"].get("HTTPStatusCode"), err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _graph_client(ctx):
    """A neptunedata client for a new private, IAM-authenticated cluster of one instance."""
    neptune = ctx.client("neptune")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-behav-ocx-")
    marks = [{"Key": "sim2real", "Value": "neptunedata"}]
    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real openCypher explain", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marks}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _remove(lambda: ec2.delete_security_group(GroupId=group_id),
                                   "InvalidGroup.NotFound", "DependencyViolation"))
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[ctx.private_ingress(8182)])
    neptune.create_db_subnet_group(DBSubnetGroupName=name, DBSubnetGroupDescription="sim2real",
                                   SubnetIds=net.private_subnet_ids, Tags=marks)
    ctx.on_cleanup(lambda: _remove(lambda: neptune.delete_db_subnet_group(DBSubnetGroupName=name),
                                   "DBSubnetGroupNotFoundFault", "InvalidDBSubnetGroupStateFault"))
    neptune.create_db_cluster(DBClusterIdentifier=name, Engine="neptune", DeletionProtection=False,
                              DBSubnetGroupName=name, VpcSecurityGroupIds=[group_id],
                              EnableIAMDatabaseAuthentication=True, StorageEncrypted=True, Tags=marks)
    ctx.on_cleanup(lambda: _remove(
        lambda: neptune.delete_db_cluster(DBClusterIdentifier=name, SkipFinalSnapshot=True),
        "DBClusterNotFoundFault", "InvalidDBClusterStateFault",
        present=lambda: neptune.describe_db_clusters(DBClusterIdentifier=name)))
    member = f"{name}-w"
    neptune.create_db_instance(DBInstanceIdentifier=member, DBInstanceClass="db.t4g.medium",
                               Engine="neptune", DBClusterIdentifier=name,
                               PubliclyAccessible=False, Tags=marks)
    ctx.on_cleanup(lambda: _remove(
        lambda: neptune.delete_db_instance(DBInstanceIdentifier=member, SkipFinalSnapshot=True),
        "DBInstanceNotFound", "InvalidDBInstanceState",
        present=lambda: neptune.describe_db_instances(DBInstanceIdentifier=member)))
    # Instance provisioning takes several minutes; bound the wait by the check's remaining time.
    limit = time.monotonic() + min(1500, ctx.time_left() - 400)
    state = None
    while time.monotonic() < limit:
        state = neptune.describe_db_instances(DBInstanceIdentifier=member)["DBInstances"][0]["DBInstanceStatus"]
        if state == "available":
            break
        time.sleep(2)
    assert state == "available", f"the cluster instance last reported status {state!r}"
    cluster = neptune.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0]
    return ctx.client("neptunedata",
                      endpoint_url=ctx.endpoint_url(f"{cluster['Endpoint']}:{cluster['Port']}"))


def _remove(delete, gone, busy, present=None):
    """Send delete (again while the resource is busy), then poll present() until the gone code."""
    limit = time.monotonic() + 1200
    sent = False
    while True:
        try:
            if not sent:
                delete()
                sent = True
            if present is None:
                return
            present()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != busy:
                raise
        if time.monotonic() > limit:
            raise TimeoutError("the resource was still present 1200 s after its delete")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
