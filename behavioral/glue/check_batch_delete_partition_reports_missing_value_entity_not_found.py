"""batch-delete-partition-reports-missing-value-entity-not-found."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-partition-reports-missing-value-entity-not-found"
GROUP = "partition"
SERVICES = ["glue"]

_HELD = [["eu", "2023"], ["eu", "2024"], ["us", "2024"]]
_NEVER_HELD = ["ap", "2024"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _held_values(glue, db: str, table: str) -> list[list[str]]:
    pages = glue.get_paginator("get_partitions").paginate(DatabaseName=db, TableName=table)
    return sorted(p["Values"] for page in pages for p in page["Partitions"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BatchDeletePartition deletes the partitions a table holds and reports a value it never
    held as EntityNotFoundException in Errors, inside a success, leaving the rest untouched.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bdp-")
    create_bucket = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        create_bucket["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_bucket)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    db = ctx.unique_name("sim2real-bdp-db-")
    table = ctx.unique_name("sim2real-bdp-tbl-")
    columns = [{"Name": "reading", "Type": "double"}]

    glue.create_database(
        DatabaseInput={"Name": db, "Description": "sim2real partition batch"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    glue.create_table(
        DatabaseName=db,
        TableInput={
            "Name": table,
            "StorageDescriptor": {"Columns": columns, "Location": f"s3://{bucket}/readings/"},
            "PartitionKeys": [
                {"Name": "region", "Type": "string"},
                {"Name": "year", "Type": "string"},
            ],
        },
    )
    ctx.on_cleanup(
        _teardown(
            lambda: glue.delete_table(DatabaseName=db, Name=table), "EntityNotFoundException"
        )
    )

    created = glue.batch_create_partition(
        DatabaseName=db,
        TableName=table,
        PartitionInputList=[
            {
                "Values": v,
                "StorageDescriptor": {
                    "Columns": columns,
                    "Location": f"s3://{bucket}/readings/region={v[0]}/year={v[1]}/",
                },
            }
            for v in _HELD
        ],
    )
    assert not created.get("Errors"), f"BatchCreatePartition reported {created.get('Errors')!r}"
    assert _held_values(glue, db, table) == sorted(_HELD), (
        f"the table holds {_held_values(glue, db, table)!r} before the delete, expected {_HELD!r}"
    )

    # One held value and one the table never held, in the same request.
    mixed = glue.batch_delete_partition(
        DatabaseName=db,
        TableName=table,
        PartitionsToDelete=[{"Values": _HELD[0]}, {"Values": _NEVER_HELD}],
    )
    errors = mixed.get("Errors")
    assert isinstance(errors, list) and len(errors) == 1, (
        f"expected exactly one entry in Errors for the never-held value, got {errors!r}"
    )
    entry = errors[0]
    assert entry.get("PartitionValues") == _NEVER_HELD, (
        f"the error names partition values {entry.get('PartitionValues')!r}, "
        f"expected {_NEVER_HELD!r}"
    )
    detail = entry.get("ErrorDetail") or {}
    got = (detail.get("ErrorCode"), detail.get("ErrorMessage"))
    assert got == ("EntityNotFoundException", "Partition not found"), (
        f"the never-held value's ErrorDetail was {got!r}"
    )

    remaining = _held_values(glue, db, table)
    assert remaining == sorted(_HELD[1:]), (
        f"after the mixed batch the table holds {remaining!r}, expected {sorted(_HELD[1:])!r}"
    )
    gone = _refusal(
        lambda: glue.get_partition(DatabaseName=db, TableName=table, PartitionValues=_HELD[0])
    )
    assert gone == ("EntityNotFoundException", "Cannot find partition."), (
        f"reading the deleted partition answered {gone!r}"
    )
    never = _refusal(
        lambda: glue.get_partition(DatabaseName=db, TableName=table, PartitionValues=_NEVER_HELD)
    )
    assert never == ("EntityNotFoundException", "Cannot find partition."), (
        f"reading the never-held value after the batch answered {never!r}"
    )

    # The same request with only held values deletes them and reports no error.
    clean = glue.batch_delete_partition(
        DatabaseName=db,
        TableName=table,
        PartitionsToDelete=[{"Values": v} for v in _HELD[1:]],
    )
    assert not clean.get("Errors"), (
        f"a batch of held values only reported errors {clean.get('Errors')!r}"
    )
    after = _held_values(glue, db, table)
    assert after == [], f"the table still holds {after!r} after deleting every held value"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
