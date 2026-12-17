"""deleted-partition-get-rejected-while-sibling-partitions-remain."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'deleted-partition-get-rejected-while-sibling-partitions-remain'
GROUP = 'partitions'
SERVICES = ['glue']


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _values_where(glue, db: str, table: str, **filters) -> list[list[str]]:
    """Partition value lists GetPartitions returns under ``filters``, across all pages."""
    found = []
    pages = glue.get_paginator("get_partitions").paginate(
        DatabaseName=db, TableName=table, **filters)
    for page in pages:
        found += [p["Values"] for p in page["Partitions"]]
    return sorted(found)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After DeletePartition, GetPartition and a second delete of those values are not found,
    while partitions sharing a key value stay readable and the values can be added again.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-partdel-").lower()
    # S3 refuses a LocationConstraint naming us-east-1; this is not a region pin.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    db = ctx.unique_name("sim2real_partdel_").lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    table = "readings"
    location = f"s3://{bucket}/readings/"
    glue.create_table(DatabaseName=db, TableInput={
        "Name": table, "TableType": "EXTERNAL_TABLE",
        "PartitionKeys": [{"Name": "site", "Type": "string"}, {"Name": "day", "Type": "string"}],
        "StorageDescriptor": {"Columns": [{"Name": "reading", "Type": "double"}],
                              "Location": location},
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))

    rows = [["north", "2024-03-01"], ["north", "2024-03-02"], ["south", "2024-03-01"]]

    def _partition(values: list[str]) -> dict:
        return {"Values": values, "StorageDescriptor": {
            "Columns": [{"Name": "reading", "Type": "double"}],
            "Location": f"{location}site={values[0]}/day={values[1]}/"}}

    for values in rows:
        glue.create_partition(DatabaseName=db, TableName=table, PartitionInput=_partition(values))

    target, sibling = rows[0], rows[1]
    before = glue.get_partition(DatabaseName=db, TableName=table, PartitionValues=target)
    assert before["Partition"]["Values"] == target, (
        f"GetPartition before the delete returned {before['Partition']['Values']!r}"
    )

    glue.delete_partition(DatabaseName=db, TableName=table, PartitionValues=target)

    got = _refusal(lambda: glue.get_partition(DatabaseName=db, TableName=table,
                                              PartitionValues=target))
    assert got == ("EntityNotFoundException", "Cannot find partition."), (
        f"GetPartition on the deleted partition answered {got!r}"
    )
    again = _refusal(lambda: glue.delete_partition(DatabaseName=db, TableName=table,
                                                   PartitionValues=target))
    assert again == ("EntityNotFoundException", "Partition not found"), (
        f"deleting the partition a second time answered {again!r}"
    )

    kept = glue.get_partition(DatabaseName=db, TableName=table, PartitionValues=sibling)
    kept_loc = kept["Partition"]["StorageDescriptor"]["Location"]
    assert kept["Partition"]["Values"] == sibling and kept_loc == _partition(sibling)[
        "StorageDescriptor"]["Location"], (
        f"the sibling partition read back as {kept['Partition']['Values']!r} at {kept_loc!r}"
    )
    north = _values_where(glue, db, table, Expression="site = 'north'")
    assert north == [sibling], f"site = 'north' lists {north!r}, expected only {[sibling]!r}"
    everything = _values_where(glue, db, table)
    assert everything == sorted([sibling, rows[2]]), (
        f"the table lists {everything!r} after the delete, expected {sorted([sibling, rows[2]])!r}"
    )

    glue.create_partition(DatabaseName=db, TableName=table, PartitionInput=_partition(target))
    back = glue.get_partition(DatabaseName=db, TableName=table, PartitionValues=target)
    assert back["Partition"]["Values"] == target, (
        f"the re-added partition read back as {back['Partition']['Values']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
