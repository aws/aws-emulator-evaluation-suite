"""commit-transaction-on-cluster-without-http-endpoint-refused-until-enabled."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "commit-transaction-on-cluster-without-http-endpoint-refused-until-enabled"
GROUP = "lifecycle"
SERVICES = ["rds-data"]

_DB = "ledgerdb"
_PROVISION_BUDGET_S = 1500
_SETTLE_ERRORS = (
    "DatabaseResumingException",
    "HttpEndpointNotEnabledException",
    "DatabaseNotFoundException",
    "DatabaseUnavailableException",
)


def _within(budget_s, ctx):
    left = ctx.time_left()
    return budget_s if left is None else max(0.0, min(budget_s, max(left - 120, left / 2)))


def _poll(read, done, *, budget_s, what):
    """Re-read until done(value); raises naming what was awaited when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _refusal(fn):
    """(code, message) of the ClientError fn raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal from the cluster without its HTTP endpoint, the call succeeded: {out!r}")


def _gone(describe, missing_code, *, budget_s, what):
    """Poll describe() until it raises missing_code."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == missing_code:
                return
            raise
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what} still present after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _ignore_missing(fn, *codes):
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _build_cluster(ctx, scaling, enable_http):
    """An Aurora PostgreSQL Serverless v2 cluster with one writer, its subnet group and security
    group, each torn down after what depends on it is gone."""
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    name = ctx.unique_name("rdsd-http-")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]
    sg = ec2.create_security_group(
        GroupName=f"{name}-sg",
        Description="data api writer, no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag_list}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg: _drop_security_group(ctx, ec2, g))
    rds.create_db_subnet_group(
        DBSubnetGroupName=f"{name}-net",
        DBSubnetGroupDescription="data api writer",
        SubnetIds=net.subnet_ids,
        Tags=tag_list,
    )
    ctx.on_cleanup(lambda n=f"{name}-net": _ignore_missing(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=n), "DBSubnetGroupNotFoundFault"))
    arn = rds.create_db_cluster(
        DBClusterIdentifier=name,
        Engine="aurora-postgresql",
        DatabaseName=_DB,
        MasterUsername="ledgeradmin",
        ManageMasterUserPassword=True,
        EnableHttpEndpoint=enable_http,
        ServerlessV2ScalingConfiguration=scaling,
        DBSubnetGroupName=f"{name}-net",
        VpcSecurityGroupIds=[sg],
        DeletionProtection=False,
        Tags=tag_list,
    )["DBCluster"]["DBClusterArn"]
    ctx.on_cleanup(lambda c=name: _drop_cluster(ctx, rds, c))
    writer = f"{name}-w"
    rds.create_db_instance(
        DBInstanceIdentifier=writer,
        DBClusterIdentifier=name,
        Engine="aurora-postgresql",
        DBInstanceClass="db.serverless",
        Tags=tag_list,
    )
    ctx.on_cleanup(lambda i=writer: _drop_instance(ctx, rds, i))
    budget_s = _within(_PROVISION_BUDGET_S, ctx)
    _poll(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=writer)["DBInstances"][0]["DBInstanceStatus"],
        lambda s: s == "available",
        budget_s=budget_s,
        what="writer status available",
    )
    cluster = _poll(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0],
        lambda c: c["Status"] == "available" and "MasterUserSecret" in c,
        budget_s=_within(600, ctx),
        what="cluster available with its managed secret",
    )
    return {"arn": arn, "secret": cluster["MasterUserSecret"]["SecretArn"], "writer": writer}


def _drop_instance(ctx, rds, writer):
    _ignore_missing(lambda: rds.delete_db_instance(DBInstanceIdentifier=writer, SkipFinalSnapshot=True),
                    "DBInstanceNotFound", "DBInstanceNotFoundFault")
    _gone(lambda: rds.describe_db_instances(DBInstanceIdentifier=writer), "DBInstanceNotFound",
          budget_s=_within(900, ctx), what="writer instance")


def _drop_cluster(ctx, rds, name):
    _ignore_missing(lambda: rds.delete_db_cluster(DBClusterIdentifier=name, SkipFinalSnapshot=True),
                    "DBClusterNotFoundFault")
    _gone(lambda: rds.describe_db_clusters(DBClusterIdentifier=name), "DBClusterNotFoundFault",
          budget_s=_within(900, ctx), what="cluster")


def _drop_security_group(ctx, ec2, group_id):
    """Delete the group once the writer's network interfaces have released it."""
    _poll(
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "group-id", "Values": [group_id]}])["NetworkInterfaces"],
        lambda enis: not enis,
        budget_s=_within(600, ctx),
        what="network interfaces released from the security group",
    )
    _ignore_missing(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound")


def _sql(data, db, statement, **extra):
    return data.execute_statement(resourceArn=db["arn"], secretArn=db["secret"], database=_DB,
                                  sql=statement, **extra)


def _until_served(data, db, statement, budget_s):
    """Run statement, retrying only while the writer is still starting or resuming."""
    deadline = time.monotonic() + budget_s
    attempt = 0
    while True:
        try:
            return _sql(data, db, statement)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            attempt += 1
            if code not in _SETTLE_ERRORS or time.monotonic() > deadline or attempt > 30:
                raise
            time.sleep(min(2.0 * 1.6 ** attempt, 30.0))


def _notes(data, db):
    out = _sql(data, db, "SELECT note FROM ledger ORDER BY id")
    return [row[0]["stringValue"] for row in out["records"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CommitTransaction against a cluster whose Data API endpoint is off is refused with
    HttpEndpointNotEnabledException; after EnableHttpEndpoint the same cluster commits a transaction.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/data-api.enabling.html
    """
    db = _build_cluster(ctx, {"MinCapacity": 0.5, "MaxCapacity": 1.0}, False)
    data = ctx.client("rds-data")
    rds = ctx.client("rds")

    refused = _refusal(lambda: data.commit_transaction(
        resourceArn=db["arn"], secretArn=db["secret"], transactionId="ledger-txn-0001"))
    shaped = (refused[0], refused[1].replace(db["arn"], "<cluster-arn>"))
    expected = ("HttpEndpointNotEnabledException", "HttpEndpoint is not enabled for resource <cluster-arn>.")
    assert shaped == expected, f"CommitTransaction with the endpoint off: expected {expected!r}, got {shaped!r}"

    rds.enable_http_endpoint(ResourceArn=db["arn"])
    _until_served(data, db, "CREATE TABLE ledger (id integer PRIMARY KEY, note text)", _within(600, ctx))

    txn = data.begin_transaction(resourceArn=db["arn"], secretArn=db["secret"], database=_DB)["transactionId"]
    assert isinstance(txn, str) and 0 < len(txn) <= 192, (
        f"BeginTransaction must return a transactionId that is a string of 1 to 192 characters, got {txn!r}")
    _sql(data, db, "INSERT INTO ledger (id, note) VALUES (1, 'committed')", transactionId=txn)
    status = data.commit_transaction(resourceArn=db["arn"], secretArn=db["secret"],
                                     transactionId=txn)["transactionStatus"]
    assert status == "Transaction Committed", f"expected 'Transaction Committed', got {status!r}"
    notes = _notes(data, db)
    assert notes == ["committed"], f"expected the committed row to be readable, got {notes!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
