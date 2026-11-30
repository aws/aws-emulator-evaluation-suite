"""kds-glue-deleted-iceberg-table-keeps-its-metadata-and-a-recreate-mints-a-new-table."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-glue-deleted-iceberg-table-keeps-its-metadata-and-a-recreate-mints-a-new-table"
GROUP = "glue-iceberg-table"
SERVICES = ["glue", "s3"]


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return it, or raise at the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises if the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it")


def _keys(ctx, bucket: str, prefix: str = "") -> list[str]:
    """Every key under prefix, paginated."""
    s3 = ctx.client("s3")
    out: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out += [o["Key"] for o in page.get("Contents", [])]
    return out


def _mint_bucket(ctx) -> str:
    """A fresh sink bucket, emptied before deletion at cleanup.

    on_cleanup is LIFO, so the delete is registered before the emptier.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-kds-")

    def _empty() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if batch:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(_empty)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region that refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _mint_database(ctx) -> str:
    """A fresh Glue database; the underscore prefix keeps the name in Glue's allowed charset."""
    glue = ctx.client("glue")
    db = ctx.unique_name("sim2real_kds_")
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    glue.create_database(DatabaseInput={"Name": db}, Tags={"sim2real": CHECK})
    return db


_COLUMNS = [{"Name": "id", "Type": "string"},
            {"Name": "data", "Type": "string"},
            {"Name": "timestamp", "Type": "timestamp"}]


def _mint_table(ctx, db: str, bucket: str, table: str) -> str:
    """A Glue table under db created through OpenTableFormatInput.IcebergInput."""
    glue = ctx.client("glue")
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))
    glue.create_table(
        DatabaseName=db,
        TableInput={"Name": table, "TableType": "EXTERNAL_TABLE",
                    "StorageDescriptor": {"Columns": list(_COLUMNS),
                                          "Location": f"s3://{bucket}/iceberg/{table}/"}},
        OpenTableFormatInput={"IcebergInput": {"MetadataOperation": "CREATE", "Version": "2"}})
    return table


def _metadata_location(glue, db: str, table: str) -> str:
    return glue.get_table(DatabaseName=db, Name=table)["Table"]["Parameters"]["metadata_location"]


@tags("axis:happy-path", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteTable on an Iceberg table removes only the catalog entry: its metadata.json stays in
    S3, and re-creating the name mints a new table with a new metadata file and table-uuid.
    """
    bucket = _mint_bucket(ctx)
    db = _mint_database(ctx)
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    table = _mint_table(ctx, db, bucket, "recreated_table")

    first = _metadata_location(glue, db, table)
    first_key = first[len(f"s3://{bucket}/"):]
    _poll(lambda: _keys(ctx, bucket, f"iceberg/{table}/metadata/"),
          lambda got: first_key in got, timeout_s=60.0, interval_s=2.0,
          description="the first table's metadata object landed")
    first_meta = json.loads(s3.get_object(Bucket=bucket, Key=first_key)["Body"].read())
    first_uuid = first_meta["table-uuid"]

    glue.delete_table(DatabaseName=db, Name=table)
    got = _error(lambda: glue.get_table(DatabaseName=db, Name=table))
    want = ("EntityNotFoundException", "Entity Not Found")
    assert got == want, f"GetTable on the deleted table raised {got!r}, expected {want!r}"
    listed = [t["Name"] for t in glue.get_tables(DatabaseName=db)["TableList"]]
    assert table not in listed, f"GetTables still lists the deleted table: {listed!r}"
    kept = _keys(ctx, bucket, f"iceberg/{table}/metadata/")
    assert kept == [first_key], (
        f"after DeleteTable the metadata prefix holds {kept!r}; Glue drops only the catalog "
        f"entry, so exactly {first_key!r} must remain"
    )

    # The name is reusable, and the re-create is a new table, not the old one restored.
    _mint_table(ctx, db, bucket, table)
    second = _metadata_location(glue, db, table)
    assert second != first and second.startswith(f"s3://{bucket}/iceberg/{table}/metadata/"), (
        f"the re-created table points at {second!r}; it must name a new metadata file under the "
        f"table location, not the deleted table's {first!r}"
    )
    second_key = second[len(f"s3://{bucket}/"):]
    both = _poll(lambda: _keys(ctx, bucket, f"iceberg/{table}/metadata/"),
                 lambda got: second_key in got, timeout_s=60.0, interval_s=2.0,
                 description="the re-created table's metadata object landed")
    assert sorted(both) == sorted([first_key, second_key]), (
        f"the metadata prefix holds {both!r}, expected the old and the new metadata file only"
    )
    second_meta = json.loads(s3.get_object(Bucket=bucket, Key=second_key)["Body"].read())
    assert second_meta["table-uuid"] != first_uuid, (
        f"the re-created table reuses the deleted table's table-uuid {first_uuid!r}"
    )
    assert second_meta["snapshots"] == [], (
        f"the re-created table starts with snapshots {second_meta['snapshots']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
