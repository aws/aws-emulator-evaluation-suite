"""retention-optimizer-run-rate-above-168-hours-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retention-optimizer-run-rate-above-168-hours-rejected"
GROUP = "table-optimizer"
SERVICES = ["glue"]

_MAX_RUN_RATE_HOURS = 168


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


def _refusal(fn) -> tuple[str, str, str]:
    """(code, message, request id) of a call that must be refused; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A retention optimizer whose runRateInHours is one past the documented 168-hour maximum is
    refused and leaves no optimizer on the table; the same create at exactly 168 hours succeeds.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-glue-rate-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))

    database = ctx.unique_name("sim2real_glue_rate_db_").replace("-", "_")
    table = "orders"
    role_arn = _optimizer_role(ctx, iam, bucket, database, table)

    glue.create_database(DatabaseInput={"Name": database, "Description": "retention run rate"})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))

    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "StorageDescriptor": {
                "Columns": [{"Name": "order_id", "Type": "string"}],
                "Location": f"s3://{bucket}/{table}/",
            },
        },
        OpenTableFormatInput={"IcebergInput": {"MetadataOperation": "CREATE", "Version": "2"}},
    )
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_table(DatabaseName=database, Name=table), "EntityNotFoundException"
    ))

    keys = {"CatalogId": ctx.account, "DatabaseName": database, "TableName": table}

    def config(hours: int) -> dict:
        return {
            "roleArn": role_arn,
            "enabled": False,
            "retentionConfiguration": {"icebergConfiguration": {"runRateInHours": hours}},
        }

    probe = {"catalogId": ctx.account, "databaseName": database, "tableName": table, "type": "retention"}
    # The role is exercised by a legal create first, so the refusal below cannot be propagation.
    _create_when_role_usable(lambda: glue.create_table_optimizer(
        **keys, Type="retention", TableOptimizerConfiguration=config(_MAX_RUN_RATE_HOURS)
    ))
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_table_optimizer(**keys, Type="retention"), "EntityNotFoundException"
    ))
    at_limit = glue.get_table_optimizer(**keys, Type="retention")["TableOptimizer"]["configuration"]
    hours = at_limit["retentionConfiguration"]["icebergConfiguration"]["runRateInHours"]
    assert hours == _MAX_RUN_RATE_HOURS, f"runRateInHours read back as {hours!r}, expected 168"
    glue.delete_table_optimizer(**keys, Type="retention")
    gone = glue.batch_get_table_optimizer(Entries=[probe])
    assert gone["TableOptimizers"] == [], f"the deleted optimizer still reads back: {gone['TableOptimizers']!r}"

    code, message, request_id = _refusal(lambda: glue.create_table_optimizer(
        **keys, Type="retention", TableOptimizerConfiguration=config(_MAX_RUN_RATE_HOURS + 1)
    ))
    expected = (
        "Request Validation Failed with error: Run rate for ICEBERG tables must be between 3 and 168 hours"
        f" (Service: glue; Status Code: 400; Error Code: InvalidInputException; Request ID: {request_id};"
        " Proxy: null)"
    )
    assert (code, message) == ("InvalidInputException", expected), (
        f"runRateInHours 169 was refused with {code!r}: {message!r}"
    )
    after = glue.batch_get_table_optimizer(Entries=[probe])
    assert after["TableOptimizers"] == [], (
        f"a refused create left an optimizer on the table: {after['TableOptimizers']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
