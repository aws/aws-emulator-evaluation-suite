"""get-propertygraph-statistics-after-delete-raises-not-available."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-propertygraph-statistics-after-delete-raises-not-available"
GROUP = "overly-permissive"
SERVICES = ["neptunedata"]


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """After DeletePropertygraphStatistics, GetPropertygraphStatistics raises
    StatisticsNotAvailableException or reports the statistics inactive or without an id, never the
    stale payload; a refresh brings a real statisticsId back."""
    cluster = _own_neptune_cluster(ctx, "db.r6g.large")
    endpoint = cluster["Endpoint"]
    client = ctx.client("neptunedata", endpoint_url=ctx.endpoint_url(f"{endpoint}:{cluster['Port']}"))

    def _reenable() -> None:
        client.manage_propertygraph_statistics(mode="refresh")

    ctx.on_cleanup(_reenable)

    # Setup: force statistics to exist.
    client.manage_propertygraph_statistics(mode="refresh")
    _wait_for_statistics_id(client, present=True)
    generated = client.get_propertygraph_statistics()
    assert generated["payload"]["statisticsId"] not in (None, "-1"), (
        f"positive control failed: expected a real statisticsId after refresh, "
        f"got {generated['payload'].get('statisticsId')!r}"
    )

    # Break: delete them.
    client.delete_propertygraph_statistics()

    # Assert the effect: reads now report the statistics gone -- either raised
    # as a dedicated error, or reflected in the payload's `active` flag flipping
    # to false (Neptune returns 200 with the last-known statisticsId
    # still present but marked inactive, rather than raising or clearing the id).
    deadline = time.monotonic() + 30
    payload = None
    while time.monotonic() < deadline:
        try:
            after_delete = client.get_propertygraph_statistics()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            assert code == "StatisticsNotAvailableException", (
                f"expected StatisticsNotAvailableException after delete, got {code!r}"
            )
            payload = None
            break
        payload = after_delete.get("payload", {})
        if payload.get("active") is False or payload.get("statisticsId") in (None, "-1"):
            break
        time.sleep(2)
    else:
        raise AssertionError(f"statistics were never reported deleted (last payload: {payload!r})")

    # Positive control: regenerating statistics makes reads succeed again, in the
    # same file, proving the rejection above was state-specific and not a stub
    # that always throws for this endpoint.
    client.manage_propertygraph_statistics(mode="refresh")
    _wait_for_statistics_id(client, present=True)
    restored = client.get_propertygraph_statistics()
    assert restored["payload"]["statisticsId"] not in (None, "-1"), (
        f"restore control failed: expected a real statisticsId after re-refresh, "
        f"got {restored['payload'].get('statisticsId')!r}"
    )


def _wait_for_statistics_id(client, *, present: bool, timeout_s: float = 60.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            stats = client.get_propertygraph_statistics()["payload"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StatisticsNotAvailableException":
                stats = {"statisticsId": None}
            else:
                raise
        has_id = stats.get("statisticsId") not in (None, "-1")
        if has_id == present:
            return
        time.sleep(2)
    raise AssertionError(f"statistics availability never reached present={present}")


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
