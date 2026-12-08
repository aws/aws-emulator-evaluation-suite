"""create-integration-members-round-trip-on-describe."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-integration-members-round-trip-on-describe"
GROUP = "integrations"
SERVICES = ["rds"]

_TAG = {"Key": "sim2real", "Value": CHECK}


def _arn(ctx, service: str, resource: str) -> re.Pattern:
    """An ARN pattern pinned to this run's account and Region, any partition."""
    return re.compile(
        rf"^arn:aws[a-z-]*:{service}:{re.escape(ctx.region)}:{re.escape(ctx.account)}:{resource}$"
    )


def _left(ctx, cap_s: float) -> float:
    """A wait's bound: cap_s, cut to the runner's remaining time when it has one."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _poll(read, done, what: str, budget_s: float):
    """Read until done(value) holds; raise naming the last value when budget_s runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s, last read {value!r}")
        time.sleep(2)


def _gone(delete, read, gone_codes: set, busy_codes: set, what: str, budget_s: float = 1500.0):
    """Delete (retrying while a busy code answers), then read until a gone code answers."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            delete()
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes or time.monotonic() >= deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} still present after {budget_s:.0f}s")
        time.sleep(2)


def _integration_absent(rds, arn: str):
    """Raise a not-found ClientError shape once DescribeIntegrations no longer lists ``arn``."""
    found = rds.describe_integrations(IntegrationIdentifier=arn)["Integrations"]
    if not found:
        raise ClientError({"Error": {"Code": "IntegrationNotFoundFault", "Message": ""}},
                          "DescribeIntegrations")
    return found


def _active(found: list) -> bool:
    """True once the one integration listed is active; a failed one ends the wait at once."""
    if len(found) == 1 and found[0]["Status"] == "failed":
        raise AssertionError(
            f"integration failed instead of becoming active; errors {found[0].get('Errors')!r}"
        )
    return len(found) == 1 and found[0]["Status"] == "active"


def _key(ctx, kms, partition: str) -> str:
    """A symmetric key whose policy lets Redshift create grants on it and describe it."""
    root = f"arn:{partition}:iam::{ctx.account}:root"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdministers", "Effect": "Allow", "Principal": {"AWS": root},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "RedshiftGrants", "Effect": "Allow",
             "Principal": {"Service": "redshift.amazonaws.com"},
             "Action": ["kms:CreateGrant", "kms:DescribeKey"], "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
        ],
    }
    key = kms.create_key(
        Description="sim2real integration key",
        Policy=json.dumps(policy),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=key["KeyId"]: kms.schedule_key_deletion(
        KeyId=kid, PendingWindowInDays=7))
    assert _arn(ctx, "kms", "key/[0-9a-f-]{36}").match(key["Arn"]), (
        f"CreateKey returned an ARN of unexpected shape: {key['Arn']!r}"
    )
    return key["Arn"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every member CreateIntegration sets (name, source, target, key, encryption context, data
    filter, description, tags) comes back unchanged from DescribeIntegrations once it is active.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/zero-etl.creating.html
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/zero-etl.filtering.html
    """
    rds = ctx.client("rds")
    kms = ctx.client("kms")
    rss = ctx.client("redshift-serverless")
    redshift = ctx.client("redshift")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    subnets = list(ctx.network().subnet_ids)
    assert len(subnets) >= 2, f"the network offers {len(subnets)} subnet(s); a DB subnet group needs 2"

    encryption_context = {"workload": "orders-analytics"}
    key_arn = _key(ctx, kms, partition)

    subnet_group = ctx.unique_name("sim2real-zetl-sn-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group, DBSubnetGroupDescription="sim2real integration source",
        SubnetIds=subnets, Tags=[_TAG],
    )
    ctx.on_cleanup(lambda: _gone(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnet_group),
        lambda: rds.describe_db_subnet_groups(DBSubnetGroupName=subnet_group),
        {"DBSubnetGroupNotFoundFault"}, {"InvalidDBSubnetGroupStateFault"},
        f"subnet group {subnet_group}", 600.0,
    ))

    params = ctx.unique_name("sim2real-zetl-pg-")
    rds.create_db_cluster_parameter_group(
        DBClusterParameterGroupName=params, DBParameterGroupFamily="aurora-mysql8.0",
        Description="sim2real binlog settings for an integration source", Tags=[_TAG],
    )
    ctx.on_cleanup(lambda: _gone(
        lambda: rds.delete_db_cluster_parameter_group(DBClusterParameterGroupName=params),
        lambda: rds.describe_db_cluster_parameter_groups(DBClusterParameterGroupName=params),
        {"DBParameterGroupNotFound"}, {"InvalidDBParameterGroupState"},
        f"cluster parameter group {params}", 600.0,
    ))
    # The binlog settings an Aurora MySQL integration source needs; the global-database binlog
    # replication is switched off so enhanced binlog may be switched on.
    binlog = [("binlog_format", "ROW"), ("binlog_row_image", "full"),
              ("binlog_row_metadata", "FULL"), ("binlog_backup", "0"),
              ("binlog_replication_globaldb", "0"), ("aurora_enhanced_binlog", "1")]
    rds.modify_db_cluster_parameter_group(
        DBClusterParameterGroupName=params,
        Parameters=[{"ParameterName": n, "ParameterValue": v, "ApplyMethod": "pending-reboot"}
                    for n, v in binlog],
    )

    cluster_id = ctx.unique_name("sim2real-zetl-src-")
    db_user = "dbowner"
    db_password = "Zz9" + secrets.token_hex(12)
    cluster = rds.create_db_cluster(
        DBClusterIdentifier=cluster_id, Engine="aurora-mysql", MasterUsername=db_user,
        MasterUserPassword=db_password, DBSubnetGroupName=subnet_group,
        DBClusterParameterGroupName=params, Tags=[_TAG],
    )["DBCluster"]
    ctx.on_cleanup(lambda: _gone(
        lambda: rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True),
        lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id),
        {"DBClusterNotFoundFault"}, {"InvalidDBClusterStateFault"}, f"cluster {cluster_id}",
    ))
    cluster_arn = cluster["DBClusterArn"]
    assert _arn(ctx, "rds", "cluster:[a-z0-9-]+").match(cluster_arn), (
        f"CreateDBCluster ARN has unexpected shape: {cluster_arn!r}"
    )

    instance_id = ctx.unique_name("sim2real-zetl-in-")
    rds.create_db_instance(
        DBInstanceIdentifier=instance_id, DBClusterIdentifier=cluster_id, Engine="aurora-mysql",
        DBInstanceClass="db.t4g.medium", PubliclyAccessible=False, Tags=[_TAG],
    )
    ctx.on_cleanup(lambda: _gone(
        lambda: rds.delete_db_instance(DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True),
        lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id),
        {"DBInstanceNotFound"}, {"InvalidDBInstanceState"}, f"instance {instance_id}",
    ))

    namespace = ctx.unique_name("sim2real-zetl-ns-")
    ns = rss.create_namespace(namespaceName=namespace, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(lambda: _gone(
        lambda: rss.delete_namespace(namespaceName=namespace),
        lambda: rss.get_namespace(namespaceName=namespace),
        {"ResourceNotFoundException"}, {"ConflictException"}, f"namespace {namespace}",
    ))
    namespace_arn = ns["namespace"]["namespaceArn"]
    assert _arn(ctx, "redshift-serverless", "namespace/[0-9a-f-]{36}").match(namespace_arn), (
        f"namespace ARN has unexpected shape: {namespace_arn!r}"
    )

    workgroup = ctx.unique_name("sim2real-zetl-wg-")
    rss.create_workgroup(
        workgroupName=workgroup, namespaceName=namespace, baseCapacity=8,
        publiclyAccessible=False, subnetIds=subnets,
        configParameters=[{"parameterKey": "enable_case_sensitive_identifier",
                           "parameterValue": "true"}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _gone(
        lambda: rss.delete_workgroup(workgroupName=workgroup),
        lambda: rss.get_workgroup(workgroupName=workgroup),
        {"ResourceNotFoundException"}, {"ConflictException"}, f"workgroup {workgroup}",
    ))

    _poll(lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0],
          lambda i: i["DBInstanceStatus"] == "available", "source instance available",
          _left(ctx, 1500.0))
    _poll(lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0],
          lambda c: c["Status"] == "available", "source cluster available", _left(ctx, 600.0))
    _poll(lambda: rss.get_workgroup(workgroupName=workgroup)["workgroup"],
          lambda w: w["status"] == "AVAILABLE", "workgroup available", _left(ctx, 900.0))
    _poll(lambda: rss.get_namespace(namespaceName=namespace)["namespace"],
          lambda n: n["status"] == "AVAILABLE", "namespace available", _left(ctx, 600.0))

    redshift.put_resource_policy(ResourceArn=namespace_arn, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "redshift.amazonaws.com"},
             "Action": "redshift:AuthorizeInboundIntegration", "Resource": namespace_arn,
             "Condition": {"StringEquals": {"aws:SourceArn": cluster_arn}}},
            {"Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
             "Action": "redshift:CreateInboundIntegration", "Resource": namespace_arn},
        ],
    }))

    want = {
        "IntegrationName": ctx.unique_name("sim2real-zetl-"),
        "SourceArn": cluster_arn,
        "TargetArn": namespace_arn,
        "KMSKeyId": key_arn,
        "AdditionalEncryptionContext": encryption_context,
        "DataFilter": "include: orders.*, exclude: orders.audit_log",
        "Description": "orders schema replicated for reporting",
    }
    tag_set = [_TAG, {"Key": "team", "Value": "analytics"}]
    created = rds.create_integration(**want, Tags=tag_set)
    integration_arn = created["IntegrationArn"]
    assert _arn(ctx, "rds", "integration:[0-9a-f-]+").match(integration_arn), (
        f"CreateIntegration ARN has unexpected shape: {integration_arn!r}"
    )
    ctx.on_cleanup(lambda: _gone(
        lambda: rds.delete_integration(IntegrationIdentifier=integration_arn),
        lambda: _integration_absent(rds, integration_arn),
        {"IntegrationNotFoundFault"},
        {"IntegrationConflictOperationFault", "InvalidIntegrationStateFault"},
        "integration",
    ))

    described = _poll(
        lambda: rds.describe_integrations(IntegrationIdentifier=integration_arn)["Integrations"],
        _active, "integration active", _left(ctx, 1800.0),
    )[0]
    assert described["IntegrationArn"] == integration_arn, (
        f"DescribeIntegrations returned a different ARN shape {described['IntegrationArn']!r}"
    )
    for member, value in want.items():
        assert described.get(member) == value, (
            f"{member}: DescribeIntegrations returned {described.get(member)!r}, "
            f"CreateIntegration set {value!r}"
        )
    got_tags = sorted((t["Key"], t["Value"]) for t in described.get("Tags", []))
    assert got_tags == sorted((t["Key"], t["Value"]) for t in tag_set), (
        f"Tags: DescribeIntegrations returned {got_tags!r}, CreateIntegration set {tag_set!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
