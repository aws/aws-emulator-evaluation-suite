"""s3t-non-empty-namespace-and-bucket-deletions-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3t-non-empty-namespace-and-bucket-deletions-rejected"
GROUP = "s3tables-estate-config"
SERVICES = ["s3tables"]

def _paginate(client, op, key, **kwargs):
    """Every page of a list op, since a single page is never the whole answer."""
    out, token = [], None
    while True:
        extra = {"continuationToken": token} if token else {}
        page = getattr(client, op)(**kwargs, **extra)
        out.extend(page.get(key) or [])
        token = page.get("continuationToken")
        if not token:
            return out


def _drain_and_delete(ctx, arn):
    """Teardown for one table bucket: empty it, then delete it.

    S3 Tables refuses to delete a non-empty bucket or namespace, so the single registration walks
    the children. Registered immediately after the bucket is created, so nothing it owns can
    outlive a failing assertion. A passing run already deletes everything itself, so the bucket
    being gone already is success, not a failure to raise.
    """

    def _cleanup() -> None:
        from botocore.exceptions import ClientError

        s3t = ctx.client("s3tables")
        try:
            tables = _paginate(s3t, "list_tables", "tables", tableBucketARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        for table in tables:
            s3t.delete_table(
                tableBucketARN=arn, namespace=table["namespace"][0], name=table["name"]
            )
        for ns in _paginate(s3t, "list_namespaces", "namespaces", tableBucketARN=arn):
            s3t.delete_namespace(tableBucketARN=arn, namespace=ns["namespace"][0])
        s3t.delete_table_bucket(tableBucketARN=arn)

    return _cleanup


def _settle(fetch, expected, what, *, deadline_s=60.0, interval_s=1.0):
    """Poll a listing to an expected cardinality, then return its rows.

    S3 Tables listings are eventually consistent: ListTables can return an empty page for a second
    after CreateTable returned its ARN, so asserting the first read is a race against the service
    rather than a fidelity claim. The deadline is bounded, so a genuinely wrong count still fails
    and the message quotes what was there.
    """
    deadline = time.monotonic() + deadline_s
    while True:
        rows = fetch()
        if len(rows) == expected:
            return rows
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{what}: the listing settled at {len(rows)} rows after {deadline_s}s, expected "
                f"{expected}: {rows!r}"
            )
        time.sleep(interval_s)

def _error(fn, *args, **kwargs) -> tuple[str, str]:
    """The AWS (code, message) a call raises. Raises if the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn(*args, **kwargs)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(
        f"the call was expected to be rejected but succeeded, returning {result!r}"
    )


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """Neither a namespace holding a table nor a bucket holding a namespace can be deleted: both
    answer `BadRequestException` with its exact message and both survive. Emptying them bottom-up
    then lets each delete through, in that order and no other.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(name=bucket, tags={"sim2real": "true"})["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    namespace = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])
    table = "user_events_with_sort_compaction"
    s3t.create_table(tableBucketARN=arn, namespace=namespace, name=table, format="ICEBERG")

    occupied_code, occupied_message = _error(
        s3t.delete_namespace, tableBucketARN=arn, namespace=namespace
    )
    assert occupied_code == "BadRequestException", (
        f"deleting a namespace that still holds a table was rejected with {occupied_code!r}; real "
        f"S3 Tables answers BadRequestException"
    )
    assert occupied_message == "The namespace that you tried to delete is not empty.", (
        f"got message {occupied_message!r} for a namespace delete refused while it holds a table"
    )
    populated_code, populated_message = _error(s3t.delete_table_bucket, tableBucketARN=arn)
    assert populated_code == "BadRequestException", (
        f"deleting a bucket that still holds a namespace was rejected with {populated_code!r}; "
        f"real S3 Tables answers BadRequestException"
    )
    assert populated_message == "The bucket that you tried to delete is not empty.", (
        f"got message {populated_message!r} for a bucket delete refused while it holds a namespace"
    )

    assert [n["namespace"] for n in _settle(
        lambda: _paginate(s3t, "list_namespaces", "namespaces", tableBucketARN=arn),
        1,
        "ListNamespaces after the refused namespace delete",
    )] == [[namespace]], (
        "the refused namespace delete removed the namespace anyway"
    )
    assert [t["name"] for t in _settle(
        lambda: _paginate(s3t, "list_tables", "tables", tableBucketARN=arn),
        1,
        "ListTables after the refused deletes",
    )] == [table], (
        "the refused deletes removed the table anyway"
    )
    assert s3t.get_table_bucket(tableBucketARN=arn)["name"] == bucket, (
        f"the refused bucket delete did not leave the bucket readable under {bucket!r}"
    )

    # The repair, bottom-up: each delete is accepted once its children are gone.
    s3t.delete_table(tableBucketARN=arn, namespace=namespace, name=table)
    s3t.delete_namespace(tableBucketARN=arn, namespace=namespace)
    assert _settle(
        lambda: _paginate(s3t, "list_namespaces", "namespaces", tableBucketARN=arn),
        0,
        "ListNamespaces after the accepted namespace delete",
    ) == [], (
        "the namespace delete was accepted once the table was gone, but the namespace is still "
        "listed"
    )
    s3t.delete_table_bucket(tableBucketARN=arn)
    survivors = _settle(
        lambda: [b for b in
                 _paginate(s3t, "list_table_buckets", "tableBuckets", prefix=bucket)
                 if b["name"] == bucket],
        0,
        f"ListTableBuckets filtered to {bucket!r} after the accepted bucket delete",
    )
    assert survivors == [], (
        f"the bucket delete was accepted once it was empty, but ListTableBuckets filtered to "
        f"{bucket!r} still returns {survivors!r}"
    )
if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
