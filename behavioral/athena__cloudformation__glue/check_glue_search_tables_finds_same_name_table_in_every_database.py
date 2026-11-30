"""glue-search-tables-finds-same-name-table-in-every-database."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "glue-search-tables-finds-same-name-table-in-every-database"
GROUP = "table-lookup"
SERVICES = ['athena', 'cloudformation', 'glue']


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """SearchTables on a bare table name finds it in EVERY database that holds a table of that name,
    each row carrying its own DatabaseName, and omits a differently named table beside them.
    """
    bucket = _make_bucket(ctx)
    db_a, db_b = _make_database(ctx), _make_database(ctx)
    glue = ctx.client("glue")
    name = ctx.unique_name("sim2real-athorigin-tbl-")
    for db in (db_a, db_b):
        glue.create_table(DatabaseName=db, TableInput={
            "Name": name, "StorageDescriptor": {"Columns": [{"Name": "id", "Type": "bigint"}],
                                                 "Location": f"s3://{bucket}/{db}/"}})
    glue.create_table(DatabaseName=db_a, TableInput={"Name": "unrelated_tbl"})

    def _search() -> list:
        out = []
        kw = {"SearchText": name}
        while True:
            resp = glue.search_tables(**kw)
            out.extend((t["DatabaseName"], t["Name"]) for t in resp.get("TableList", []))
            if not resp.get("NextToken"):
                return sorted(out)
            kw["NextToken"] = resp["NextToken"]

    # The search index lags creation by seconds.
    hits = _poll(_search, lambda h: len(h) >= 2, timeout_s=120.0, interval_s=3.0,
                 description=f"SearchTables finds {name} in both databases")
    assert hits == sorted([(db_a, name), (db_b, name)]), f"SearchTables({name!r}) returned {hits!r}"



def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _empty_bucket(ctx, bucket: str) -> int:
    """Delete every object version and delete marker; return what remains (a failure raises).
    The bucket is versioned, so a plain delete_objects leaves versions and DeleteBucket fails
    BucketNotEmpty. NoSuchBucket means nothing is left."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        left = 0
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            left += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
        return left
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _make_bucket(ctx) -> str:
    """A private bucket for table data and query results, deleted (every version) on cleanup."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-athorigin-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def _drop() -> None:
        _empty_bucket(ctx, bucket)
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_drop)
    return bucket


def _make_database(ctx) -> str:
    """A Glue database; DeleteDatabase cascades to every table and view inside it."""
    glue = ctx.client("glue")
    db = ctx.unique_name("sim2real-athorigin-db-")
    glue.create_database(DatabaseInput={"Name": db})

    def _drop() -> None:
        try:
            glue.delete_database(Name=db)
        except Exception as exc:  # noqa: BLE001
            if "EntityNotFound" not in str(exc):
                raise

    ctx.on_cleanup(_drop)
    return db


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
