"""gremlin-malformed-query-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gremlin-malformed-query-rejected"
GROUP = "overly-permissive"
SERVICES = ["neptunedata"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """ExecuteGremlinQuery rejects an unbalanced Gremlin string with MalformedQueryException and the
    exact parser message and creates no vertex, while a valid addV on the same label persists one."""
    cluster = _own_neptune_cluster(ctx, "db.t4g.medium")
    endpoint = cluster["Endpoint"]
    client = ctx.client("neptunedata", endpoint_url=ctx.endpoint_url(f"{endpoint}:{cluster['Port']}"))
    label = ctx.unique_name("sim2real_malformed_").replace("-", "_")

    def _cleanup() -> None:
        client.execute_gremlin_query(gremlinQuery=f"g.V().hasLabel('{label}').drop()")

    ctx.on_cleanup(_cleanup)

    bogus_query = f"g.addV('{label}').property(((("  # unbalanced/invalid syntax

    code, message = _error(lambda: client.execute_gremlin_query(gremlinQuery=bogus_query))
    assert code == "MalformedQueryException", (
        f"expected MalformedQueryException for a syntactically invalid Gremlin query, got {code!r}"
    )
    # The parser stops at the second "(" after property(, and quotes the input up to it.
    position = len(f"g.addV('{label}').property(")
    expected = (
        f"Failed to interpret Gremlin query: Query parsing failed at line 1, character position at "
        f"{position}, error message : no viable alternative at input '{bogus_query[:position + 1]}'"
    )
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    # Effect absent: the malformed call must not have created a vertex.
    count_resp = client.execute_gremlin_query(
        gremlinQuery=f"g.V().hasLabel('{label}').count()"
    )
    count = _gremlin_scalar(count_resp["result"])
    assert count == 0, f"malformed query unexpectedly created data: {count!r}"

    # Positive control: a well-formed query against the same label still works,
    # proven by an independent read rather than the mutating call's own response.
    client.execute_gremlin_query(gremlinQuery=f"g.addV('{label}')")
    added_count_resp = client.execute_gremlin_query(
        gremlinQuery=f"g.V().hasLabel('{label}').count()"
    )
    added_count = _gremlin_scalar(added_count_resp["result"])
    assert added_count == 1, (
        f"well-formed addV on the same label did not persist: expected 1 vertex, got {added_count!r}"
    )


def _error(fn):
    """Call fn(); return its botocore error code and message. An unexpected SUCCESS raises, because
    an emulator ACCEPTING a query real AWS rejects is the strongest signal available."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(
        f"real AWS rejects this malformed query, but it SUCCEEDED and returned {result!r}"
    )


def _gremlin_scalar(result):
    data = result
    if isinstance(data, dict) and "data" in data:
        data = data["data"]
    if isinstance(data, dict) and data.get("@type") == "g:List" and "@value" in data:
        data = data["@value"]
    if isinstance(data, list) and len(data) == 1:
        item = data[0]
        if isinstance(item, dict) and "@value" in item:
            return item["@value"]
        return item
    return data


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

    # A new Neptune instance takes minutes to become available; wait up to 25 minutes.
    instance_wait_s = 1500
    deadline = _time.monotonic() + instance_wait_s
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
    fails; then the teardown raises naming each step that failed. All steps share one
    1740 s deadline, inside the suite's 1800 s cleanup budget.
    """
    import time as _time
    from botocore.exceptions import ClientError as _ClientError

    teardown_deadline = _time.monotonic() + 1740

    def _gone(delete, describe, gone_code, busy_codes):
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
            if _time.monotonic() >= teardown_deadline:
                raise TimeoutError("still present at the 1740 s teardown deadline")
            _time.sleep(2)

    # Wire codes as the neptune model's awsQueryError traits give them; the suffix is not
    # uniform: DBInstanceNotFound and InvalidDBInstanceState drop "Fault", while
    # DBClusterNotFoundFault, InvalidDBClusterStateFault, DBSubnetGroupNotFoundFault and
    # InvalidDBSubnetGroupStateFault keep it (DescribeDBSubnetGroups on a missing name answers
    # DBSubnetGroupNotFoundFault on real AWS).
    steps = [
        (f"instance {instance_id}", lambda: _gone(
            lambda: neptune.delete_db_instance(DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True),
            lambda: neptune.describe_db_instances(DBInstanceIdentifier=instance_id),
            "DBInstanceNotFound", {"InvalidDBInstanceState"},
        )),
        (f"cluster {cluster_id}", lambda: _gone(
            lambda: neptune.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True),
            lambda: neptune.describe_db_clusters(DBClusterIdentifier=cluster_id),
            "DBClusterNotFoundFault", {"InvalidDBClusterStateFault"},
        )),
        (f"subnet group {subnet_group_name}", lambda: _gone(
            lambda: neptune.delete_db_subnet_group(DBSubnetGroupName=subnet_group_name),
            lambda: neptune.describe_db_subnet_groups(DBSubnetGroupName=subnet_group_name),
            "DBSubnetGroupNotFoundFault", {"InvalidDBSubnetGroupStateFault"},
        )),
        (f"security group {sg_id}", lambda: _gone(
            lambda: ec2.delete_security_group(GroupId=sg_id),
            lambda: ec2.describe_security_groups(GroupIds=[sg_id]),
            "InvalidGroup.NotFound", {"DependencyViolation"},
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
