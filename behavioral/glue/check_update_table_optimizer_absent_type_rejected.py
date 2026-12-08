"""update-table-optimizer-absent-type-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-optimizer-absent-type-rejected"
GROUP = "table-optimizers"
SERVICES = ["glue"]

_ASSUME_BY_GLUE = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "glue.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _drop_quietly(undo, *codes):
    """Call ``undo``; anything but the listed not-found codes is raised."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _rejection(call):
    """The (code, message) a call is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted: {answer!r}")


def _template(message, table):
    """The service's own sentence, with the table name masked and any client-side trailer cut."""
    return message.partition(" (Service: ")[0].replace(table, "<table>")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTableOptimizer for an optimizer type the table does not have is refused with
    EntityNotFoundException and creates nothing, while the same update of its existing type succeeds.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    catalog = ctx.client("sts").get_caller_identity()["Account"]

    bucket = ctx.unique_name("sim2real-opt-absent-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _remove_bucket():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        _drop_quietly(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")

    ctx.on_cleanup(_remove_bucket)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    db = ctx.unique_name("sim2real_absent_db_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(lambda: _drop_quietly(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    tbl = ctx.unique_name("sim2real_absent_tbl_").replace("-", "_")
    glue.create_table(
        DatabaseName=db,
        TableInput={
            "Name": tbl,
            "TableType": "EXTERNAL_TABLE",
            "StorageDescriptor": {
                "Columns": [{"Name": "k", "Type": "string"}],
                "Location": f"s3://{bucket}/data/{tbl}",
            },
        },
        OpenTableFormatInput={"IcebergInput": {"MetadataOperation": "CREATE", "Version": "2"}},
    )
    ctx.on_cleanup(lambda: _drop_quietly(lambda: glue.delete_table(DatabaseName=db, Name=tbl),
                                         "EntityNotFoundException"))

    role = ctx.unique_name("sim2real-opt-absent-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_ASSUME_BY_GLUE),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _remove_role():
        _drop_quietly(lambda: iam.delete_role_policy(RoleName=role, PolicyName="table-access"), "NoSuchEntity")
        _drop_quietly(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")

    ctx.on_cleanup(_remove_role)
    arn_base = f"arn:aws:glue:{ctx.region}:{ctx.account}"
    iam.put_role_policy(
        RoleName=role,
        PolicyName="table-access",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
                 "Resource": f"arn:aws:s3:::{bucket}/*"},
                {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": f"arn:aws:s3:::{bucket}"},
                {"Effect": "Allow", "Action": ["glue:GetTable", "glue:UpdateTable"],
                 "Resource": [f"{arn_base}:catalog", f"{arn_base}:database/{db}", f"{arn_base}:table/{db}/*"]},
            ],
        }),
    )

    where = {"CatalogId": catalog, "DatabaseName": db, "TableName": tbl}
    retention = {
        "roleArn": role_arn,
        "enabled": False,
        "retentionConfiguration": {"icebergConfiguration": {"snapshotRetentionPeriodInDays": 6}},
    }
    for attempt in range(10):
        try:
            glue.create_table_optimizer(**where, Type="retention", TableOptimizerConfiguration=retention)
            break
        except ClientError as exc:
            # Glue checks it can assume the new role; that passes once IAM has propagated.
            if exc.response["Error"]["Code"] not in ("AccessDeniedException", "InvalidInputException") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _drop_quietly(
        lambda: glue.delete_table_optimizer(**where, Type="retention"), "EntityNotFoundException"))

    compaction = {
        "roleArn": role_arn,
        "enabled": False,
        "compactionConfiguration": {"icebergConfiguration": {"strategy": "binpack"}},
    }
    code, message = _rejection(
        lambda: glue.update_table_optimizer(**where, Type="compaction", TableOptimizerConfiguration=compaction)
    )
    assert code == "EntityNotFoundException", f"update of an absent compaction optimizer: {code!r} {message!r}"
    assert _template(message, tbl) == "No optimizer of type compaction found for the table: <table>", (
        f"update of an absent compaction optimizer said {message!r}"
    )

    missing, said = _rejection(lambda: glue.get_table_optimizer(**where, Type="compaction"))
    assert missing == "EntityNotFoundException", f"the refused update left a compaction optimizer: {missing!r}"
    assert _template(said, tbl) == "No optimizer of type compaction found for the table: <table>", (
        f"GetTableOptimizer for the absent compaction optimizer said {said!r}"
    )

    retention["retentionConfiguration"]["icebergConfiguration"]["snapshotRetentionPeriodInDays"] = 8
    glue.update_table_optimizer(**where, Type="retention", TableOptimizerConfiguration=retention)
    kept = glue.get_table_optimizer(**where, Type="retention")["TableOptimizer"]["configuration"]
    period = kept["retentionConfiguration"]["icebergConfiguration"]["snapshotRetentionPeriodInDays"]
    assert period == 8, f"the update of the existing retention optimizer left period {period!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
