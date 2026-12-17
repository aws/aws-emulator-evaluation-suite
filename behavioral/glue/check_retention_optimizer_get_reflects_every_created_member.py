"""retention-optimizer-get-reflects-every-created-member."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retention-optimizer-get-reflects-every-created-member"
GROUP = "table-optimizer"
SERVICES = ["glue"]

_RETENTION = {
    "snapshotRetentionPeriodInDays": 3,
    "numberOfSnapshotsToRetain": 2,
    "cleanExpiredFiles": False,
    "runRateInHours": 12,
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Remove every object the table's metadata writes left, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _optimizer_role(ctx, iam, bucket: str, database: str, table: str) -> str:
    """A role Glue may assume, scoped by inline policy to this table and its bucket."""
    name = ctx.unique_name("sim2real-glue-opt-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "glue.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert arn == f"arn:aws:iam::{ctx.account}:role/{name}", (
        "CreateRole answered an ARN that is not arn:aws:iam::<account>:role/<the role's name>"
    )
    glue_arn = f"arn:aws:glue:{ctx.region}:{ctx.account}"
    logs_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws-glue/iceberg-retention/logs:*"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
             "Resource": [f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": [f"arn:aws:s3:::{bucket}"]},
            {"Effect": "Allow", "Action": ["glue:GetTable", "glue:UpdateTable"],
             "Resource": [f"{glue_arn}:catalog", f"{glue_arn}:database/{database}",
                          f"{glue_arn}:table/{database}/{table}"]},
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": [logs_arn]},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="table-optimizer", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="table-optimizer"), "NoSuchEntity"
    ))
    return arn


def _create_when_role_usable(fn, attempts: int = 10):
    """Retry the create while the new role is still propagating to Glue, at most ``attempts`` times."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "InvalidInputException") or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A snapshot retention optimizer reads back, through GetTableOptimizer and BatchGetTableOptimizer,
    with the catalog, database and table it was created on and every configuration member it was given.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-glue-ret-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))

    database = ctx.unique_name("sim2real_glue_ret_db_").replace("-", "_")
    table = "events"
    role_arn = _optimizer_role(ctx, iam, bucket, database, table)

    glue.create_database(DatabaseInput={"Name": database, "Description": "retention optimizer"})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))

    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "StorageDescriptor": {
                "Columns": [{"Name": "event_id", "Type": "string"}, {"Name": "amount", "Type": "int"}],
                "Location": f"s3://{bucket}/{table}/",
            },
        },
        OpenTableFormatInput={"IcebergInput": {"MetadataOperation": "CREATE", "Version": "2"}},
    )
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_table(DatabaseName=database, Name=table), "EntityNotFoundException"
    ))

    keys = {"CatalogId": ctx.account, "DatabaseName": database, "TableName": table}
    config = {
        "roleArn": role_arn,
        "enabled": False,
        "retentionConfiguration": {"icebergConfiguration": dict(_RETENTION)},
    }
    _create_when_role_usable(lambda: glue.create_table_optimizer(
        **keys, Type="retention", TableOptimizerConfiguration=config
    ))
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_table_optimizer(**keys, Type="retention"), "EntityNotFoundException"
    ))

    got = glue.get_table_optimizer(**keys, Type="retention")
    for member, want in keys.items():
        assert got.get(member) == want, f"GetTableOptimizer {member} is {got.get(member)!r}, expected {want!r}"
    optimizer = got["TableOptimizer"]
    assert optimizer["type"] == "retention", f"optimizer type is {optimizer['type']!r}, expected 'retention'"
    read_config = optimizer["configuration"]
    assert read_config["roleArn"] == role_arn, "roleArn read back differs from the role the create named"
    assert read_config["enabled"] is False, f"enabled read back as {read_config['enabled']!r}, expected False"
    iceberg = read_config["retentionConfiguration"]["icebergConfiguration"]
    for member, want in _RETENTION.items():
        assert iceberg.get(member) == want, (
            f"retention member {member} read back as {iceberg.get(member)!r}, expected {want!r}"
        )

    batch = glue.batch_get_table_optimizer(Entries=[
        {"catalogId": ctx.account, "databaseName": database, "tableName": table, "type": "retention"}
    ])
    assert batch["Failures"] == [], f"BatchGetTableOptimizer reported failures: {batch['Failures']!r}"
    assert len(batch["TableOptimizers"]) == 1, (
        f"BatchGetTableOptimizer returned {len(batch['TableOptimizers'])} optimizers, expected 1"
    )
    entry = batch["TableOptimizers"][0]
    assert (entry["catalogId"], entry["databaseName"], entry["tableName"]) == (ctx.account, database, table), (
        f"BatchGetTableOptimizer names database {entry['databaseName']!r} and table {entry['tableName']!r}"
    )
    batch_optimizer = entry["tableOptimizer"]
    assert batch_optimizer["type"] == "retention", (
        f"BatchGetTableOptimizer type is {batch_optimizer['type']!r}, expected 'retention'"
    )
    batch_config = batch_optimizer["configuration"]
    assert batch_config["roleArn"] == role_arn, (
        "BatchGetTableOptimizer roleArn differs from the role the create named"
    )
    assert batch_config["enabled"] is False, (
        f"BatchGetTableOptimizer enabled is {batch_config['enabled']!r}, expected False"
    )
    batch_iceberg = batch_config["retentionConfiguration"]["icebergConfiguration"]
    for member, want in _RETENTION.items():
        assert batch_iceberg.get(member) == want, (
            f"BatchGetTableOptimizer retention member {member} is {batch_iceberg.get(member)!r}, expected {want!r}"
        )
    assert batch_iceberg == iceberg, (
        f"BatchGetTableOptimizer retention {batch_iceberg!r} differs from GetTableOptimizer {iceberg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
