"""gremlin-fail-step-rejected-and-rolls-back."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gremlin-fail-step-rejected-and-rolls-back"
GROUP = "gremlin-data-plane"
SERVICES = ["neptunedata"]


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """A Gremlin traversal reaching fail() is refused with FailureByQueryException carrying the
    step's message, and the vertex it added before the step is not committed.

    Reference: https://docs.aws.amazon.com/neptune/latest/userguide/errors-engine-codes.html
    """
    nd = _private_graph(ctx, "db.t4g.medium")
    token = ctx.unique_name("sim2real-tok-")
    reason = "traversal halted on purpose"

    kept = nd.execute_gremlin_query(gremlinQuery=f"g.addV('Kept').property('tok', '{token}')")
    assert kept["status"]["code"] == 200, (
        f"expected status.code 200 for the committed addV, got {kept['status']!r}"
    )

    code, message = _refusal(
        lambda: nd.execute_gremlin_query(
            gremlinQuery=f"g.addV('Dropped').property('tok', '{token}').fail('{reason}')"
        )
    )
    assert code == "FailureByQueryException", f"expected FailureByQueryException, got {code!r}"
    assert message == reason, f"expected the fail() message {reason!r}, got {message!r}"

    rows = nd.execute_open_cypher_query(
        openCypherQuery="MATCH (n {tok: $tok}) RETURN labels(n) AS names",
        parameters=json.dumps({"tok": token}),
    )["results"]
    labels = sorted(name for row in rows for name in row["names"])
    assert labels == ["Kept"], (
        f"expected only the committed 'Kept' vertex to carry the token, got labels {labels!r}"
    )


def _refusal(call):
    """(code, message) of the ClientError call() raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, but the request succeeded with {answer!r}")


def _private_graph(ctx, instance_class):
    """A one-writer cluster in private subnets with IAM auth; returns its signed neptunedata client.

    Retries are off so a server-side answer is seen once, never re-sent.
    """
    neptune = ctx.client("neptune")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    base = ctx.unique_name("sim2real-behav-npd-")
    marker = [{"Key": "sim2real", "Value": CHECK}]
    sg = ec2.create_security_group(
        GroupName=f"{base}-sg", Description="sim2real graph cluster", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marker}],
    )["GroupId"]
    ctx.on_cleanup(lambda sg_id=sg: _drop_sg(ec2, sg_id))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[ctx.private_ingress(8182)])
    subnets = f"{base}-sn"
    neptune.create_db_subnet_group(
        DBSubnetGroupName=subnets, DBSubnetGroupDescription="sim2real graph cluster",
        SubnetIds=net.private_subnet_ids, Tags=marker,
    )
    ctx.on_cleanup(lambda n=subnets: _drop_subnet_group(neptune, n))
    neptune.create_db_cluster(
        DBClusterIdentifier=base, Engine="neptune", DeletionProtection=False,
        StorageEncrypted=True, DBSubnetGroupName=subnets, VpcSecurityGroupIds=[sg],
        EnableIAMDatabaseAuthentication=True, Tags=marker,
    )
    ctx.on_cleanup(lambda c=base: _drop_cluster(neptune, c))
    writer = f"{base}-w"
    neptune.create_db_instance(
        DBInstanceIdentifier=writer, DBInstanceClass=instance_class, Engine="neptune",
        DBClusterIdentifier=base, PubliclyAccessible=False, Tags=marker,
    )
    ctx.on_cleanup(lambda i=writer: _drop_instance(neptune, i))
    budget_s = min(1500.0, _wait_budget(ctx, 300))
    deadline = time.monotonic() + budget_s
    while neptune.describe_db_instances(DBInstanceIdentifier=writer)["DBInstances"][0][
        "DBInstanceStatus"
    ] != "available":
        if time.monotonic() > deadline:
            raise AssertionError(f"writer instance not available within {budget_s:.0f}s")
        time.sleep(2)
    cluster = neptune.describe_db_clusters(DBClusterIdentifier=base)["DBClusters"][0]
    return ctx.client(
        "neptunedata",
        endpoint_url=ctx.endpoint_url(f"{cluster['Endpoint']}:{cluster['Port']}"),
        config=Config(retries={"total_max_attempts": 1}, read_timeout=120),
    )


def _gone_after(delete, describe, gone_code, busy_code, budget_s=900):
    """Send delete (again only while the holder is busy), then poll describe until gone_code."""
    deadline = time.monotonic() + budget_s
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
            raise AssertionError(f"still present after {budget_s}s")
        time.sleep(2)


def _drop_instance(neptune, ident):
    _gone_after(
        lambda: neptune.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True),
        lambda: neptune.describe_db_instances(DBInstanceIdentifier=ident),
        "DBInstanceNotFound", "InvalidDBInstanceState",
    )


def _drop_cluster(neptune, ident):
    _gone_after(
        lambda: neptune.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True),
        lambda: neptune.describe_db_clusters(DBClusterIdentifier=ident),
        "DBClusterNotFoundFault", "InvalidDBClusterStateFault",
    )


def _drop_subnet_group(neptune, name):
    _gone_after(
        lambda: neptune.delete_db_subnet_group(DBSubnetGroupName=name),
        lambda: neptune.describe_db_subnet_groups(DBSubnetGroupName=name),
        "DBSubnetGroupNotFoundFault", "InvalidDBSubnetGroupStateFault",
    )


def _drop_sg(ec2, sg_id):
    _gone_after(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        lambda: ec2.describe_security_groups(GroupIds=[sg_id]),
        "InvalidGroup.NotFound", "DependencyViolation",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
