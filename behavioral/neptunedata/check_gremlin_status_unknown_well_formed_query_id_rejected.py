"""gremlin-status-unknown-well-formed-query-id-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gremlin-status-unknown-well-formed-query-id-rejected"
GROUP = "query-status-lookup"
SERVICES = ["neptunedata"]
# A well-formed UUID no query on a newly created cluster can carry.
UNUSED_QUERY_ID = "00000000-0000-4000-8000-000000000001"


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """A Gremlin status lookup for a well-formed UUID that names no running query is refused with
    InvalidParameterException naming that id, while listing running queries succeeds.

    Reference: https://docs.aws.amazon.com/neptune/latest/userguide/gremlin-api-status.html
    """
    graph = _graph_client(ctx)
    running = graph.list_gremlin_queries()
    assert isinstance(running.get("queries"), list), f"query listing carried no list: {running!r}"

    status, code, message = _refusal(lambda: graph.get_gremlin_query_status(queryId=UNUSED_QUERY_ID))
    assert code == "InvalidParameterException", f"status of an unknown query answered code {code!r}"
    assert message == f"Supplied queryId {UNUSED_QUERY_ID} is invalid", f"message was {message!r}"
    assert status == 400, f"status of an unknown query answered HTTP {status!r}"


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
    name = ctx.unique_name("sim2real-behav-grs-")
    marks = [{"Key": "sim2real", "Value": "neptunedata"}]
    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real Gremlin status", VpcId=net.vpc_id,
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
