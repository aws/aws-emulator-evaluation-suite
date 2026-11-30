"""propertygraph-summary-reflects-added-vertices."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "propertygraph-summary-reflects-added-vertices"
GROUP = "gremlin-data-plane"
SERVICES = ["neptunedata"]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """A new vertex label written by Gremlin appears in GetPropertygraphSummary's nodeLabels after a
    statistics refresh (polled: the summary is computed on demand), with numNodes of at least 2."""
    cluster = _own_neptune_cluster(ctx, "db.r6g.large")
    endpoint = cluster["Endpoint"]
    client = ctx.client("neptunedata", endpoint_url=ctx.endpoint_url(f"{endpoint}:{cluster['Port']}"))
    label = ctx.unique_name("sim2real_summary_").replace("-", "_")

    def _cleanup() -> None:
        client.execute_gremlin_query(gremlinQuery=f"g.V().hasLabel('{label}').drop()")

    ctx.on_cleanup(_cleanup)

    client.execute_gremlin_query(gremlinQuery=f"g.addV('{label}')")
    client.execute_gremlin_query(gremlinQuery=f"g.addV('{label}')")

    deadline = time.monotonic() + 90
    last_labels: list[str] = []
    last_nodes = 0
    while time.monotonic() < deadline:
        client.manage_propertygraph_statistics(mode="refresh")
        graph_summary = client.get_propertygraph_summary(mode="DETAILED")["payload"]["graphSummary"]
        last_labels = graph_summary.get("nodeLabels", [])
        last_nodes = graph_summary.get("numNodes", 0)
        if label in last_labels:
            break
        time.sleep(3)
    else:
        raise AssertionError(
            f"label {label!r} never appeared in propertygraph summary nodeLabels "
            f"(last seen: {last_labels!r})"
        )

    assert last_nodes >= 2, last_nodes


def _own_neptune_cluster(ctx, instance_class: str) -> dict:
    """Create this check's own Neptune cluster and one instance in the run's shared network,
    register their teardown, and return the cluster once its instance is available.

    neptunedata has no regional endpoint: every operation targets one cluster, reached from inside
    the network's VPC. The instance sits in the private subnets and is not publicly accessible, the
    security group admits port 8182 only from ctx.private_ingress, and the cluster requires IAM
    database authentication, so every request carries a SigV4 signature.
    """
    import time as _time
    from botocore.exceptions import ClientError as _ClientError

    neptune = ctx.client("neptune")
    ec2 = ctx.client("ec2")
    network = ctx.network()
    cluster_id = ctx.unique_name("sim2real-behav-neptunedata-")
    instance_id = f"{cluster_id}-i1"
    subnet_group_name = f"{cluster_id}-subnets"
    tags = [
        {"Key": "sim2real:managed", "Value": "true"},
        {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    ]

    sg_id = ec2.create_security_group(
        GroupName=f"{cluster_id}-sg",
        Description="sim2real neptunedata check",
        VpcId=network.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tags}],
    )["GroupId"]
    ctx.on_cleanup(
        lambda: _delete_neptune_cluster(neptune, ec2, instance_id, cluster_id, subnet_group_name, sg_id)
    )
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(8182)])
    neptune.create_db_subnet_group(
        DBSubnetGroupName=subnet_group_name,
        DBSubnetGroupDescription="sim2real neptunedata check",
        SubnetIds=network.private_subnet_ids,
        Tags=tags,
    )
    neptune.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="neptune",
        DeletionProtection=False,
        StorageEncrypted=True,
        DBSubnetGroupName=subnet_group_name,
        VpcSecurityGroupIds=[sg_id],
        EnableIAMDatabaseAuthentication=True,
        Tags=tags,
    )
    neptune.create_db_instance(
        DBInstanceIdentifier=instance_id,
        DBInstanceClass=instance_class,
        Engine="neptune",
        DBClusterIdentifier=cluster_id,
        PubliclyAccessible=False,
        Tags=tags,
    )

    deadline = _time.monotonic() + 1500
    status = None
    while _time.monotonic() < deadline:
        try:
            status = neptune.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]["DBInstanceStatus"]
        except _ClientError as exc:
            if exc.response["Error"]["Code"] != "DBInstanceNotFound":
                raise
        if status == "available":
            break
        if status in ("failed", "incompatible-parameters", "incompatible-network"):
            raise AssertionError(f"Neptune instance entered a bad state: {status}")
        _time.sleep(2)
    else:
        raise AssertionError(f"Neptune instance never became available (last status: {status})")

    return neptune.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]


def _delete_neptune_cluster(neptune, ec2, instance_id, cluster_id, subnet_group_name, sg_id):
    """Delete the instance, the cluster (no final snapshot), its subnet group and its security
    group, in that order, waiting for each delete. Every step runs even if an earlier one
    fails; then the teardown raises naming each step that failed. The waits sum to at most
    1740 s, inside the suite's 1800 s cleanup budget.
    """
    import time as _time
    from botocore.exceptions import ClientError as _ClientError

    def _gone(delete, describe, gone_code, busy_codes, timeout_s):
        deadline = _time.monotonic() + timeout_s
        deleted = False
        while True:
            try:
                if not deleted:
                    delete()
                    deleted = True
                describe()
            except _ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == gone_code:
                    return
                if code not in busy_codes:
                    raise
            if _time.monotonic() >= deadline:
                raise TimeoutError(f"still present after {timeout_s}s")
            _time.sleep(15)

    # Wire codes as the neptune model's awsQueryError traits give them; the suffix is not
    # uniform: DBInstanceNotFound and InvalidDBInstanceState drop "Fault", while
    # DBClusterNotFoundFault, InvalidDBClusterStateFault, DBSubnetGroupNotFoundFault and
    # InvalidDBSubnetGroupStateFault keep it (DescribeDBSubnetGroups on a missing name answers
    # DBSubnetGroupNotFoundFault on real AWS).
    steps = [
        (f"instance {instance_id}", lambda: _gone(
            lambda: neptune.delete_db_instance(DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True),
            lambda: neptune.describe_db_instances(DBInstanceIdentifier=instance_id),
            "DBInstanceNotFound", {"InvalidDBInstanceState"}, 900,
        )),
        (f"cluster {cluster_id}", lambda: _gone(
            lambda: neptune.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True),
            lambda: neptune.describe_db_clusters(DBClusterIdentifier=cluster_id),
            "DBClusterNotFoundFault", {"InvalidDBClusterStateFault"}, 540,
        )),
        (f"subnet group {subnet_group_name}", lambda: _gone(
            lambda: neptune.delete_db_subnet_group(DBSubnetGroupName=subnet_group_name),
            lambda: neptune.describe_db_subnet_groups(DBSubnetGroupName=subnet_group_name),
            "DBSubnetGroupNotFoundFault", {"InvalidDBSubnetGroupStateFault"}, 120,
        )),
        (f"security group {sg_id}", lambda: _gone(
            lambda: ec2.delete_security_group(GroupId=sg_id),
            lambda: ec2.describe_security_groups(GroupIds=[sg_id]),
            "InvalidGroup.NotFound", {"DependencyViolation"}, 180,
        )),
    ]
    failures = []
    for what, step in steps:
        try:
            step()
        except Exception as exc:  # noqa: BLE001 - every step runs; each failure is raised below
            failures.append(f"{what}: {exc!r}")
    if failures:
        raise RuntimeError(f"Neptune teardown failed: {'; '.join(failures)}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
