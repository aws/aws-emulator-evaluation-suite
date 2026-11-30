"""s3t-get-table-with-both-the-arn-and-the-triple-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3t-get-table-with-both-the-arn-and-the-triple-rejected"
GROUP = "s3tables-estate-config"
SERVICES = ["s3tables"]

def _paginate(client, op, key, **kwargs):
    """Every page of a list op."""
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
    outlive a failing assertion.
    """

    def _cleanup() -> None:
        s3t = ctx.client("s3tables")
        for table in _paginate(s3t, "list_tables", "tables", tableBucketARN=arn):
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
    """The AWS error code and message a call raises. Raises if the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn(*args, **kwargs)
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    raise AssertionError(
        f"the call was expected to be rejected but succeeded, returning {result!r}"
    )


@tags("axis:rejection", "concern:negative-classes", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """GetTable takes EITHER a table ARN alone OR the bucket/namespace/name triple, never both:
    the ARN-and-triple-together shape and a PARTIAL triple (one or two of the three members, no
    ARN) are both rejected with the identical `BadRequestException`, and both legal shapes agree."""
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(name=bucket, tags={"sim2real-behav": CHECK})["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    namespace = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])
    table = "user_events_with_sort_compaction"
    created = s3t.create_table(
        tableBucketARN=arn, namespace=namespace, name=table, format="ICEBERG"
    )

    expected_message = (
        "Invalid input: Must provide either table arn alone OR all of (table bucket arn, "
        "namespace, table name) together"
    )
    both_code, both_message = _error(
        s3t.get_table,
        tableArn=created["tableARN"],
        tableBucketARN=arn,
        namespace=namespace,
        name=table,
    )
    assert (both_code, both_message) == ("BadRequestException", expected_message), (
        f"GetTable with the ARN and the triple together was rejected with "
        f"{(both_code, both_message)!r}; real S3 Tables answers "
        f"('BadRequestException', {expected_message!r}) because exactly one of the two forms "
        f"is allowed"
    )

    bucket_only_code, bucket_only_message = _error(s3t.get_table, tableBucketARN=arn)
    assert (bucket_only_code, bucket_only_message) == ("BadRequestException", expected_message), (
        f"GetTable with only the bucket ARN of the triple was rejected with "
        f"{(bucket_only_code, bucket_only_message)!r}, expected "
        f"('BadRequestException', {expected_message!r}) — a partial triple satisfies neither legal "
        f"shape, same as providing none of the four members"
    )
    ns_and_name_code, ns_and_name_message = _error(s3t.get_table, namespace=namespace, name=table)
    assert (ns_and_name_code, ns_and_name_message) == ("BadRequestException", expected_message), (
        f"GetTable with the namespace and name but no bucket ARN was rejected with "
        f"{(ns_and_name_code, ns_and_name_message)!r}, expected "
        f"('BadRequestException', {expected_message!r}) — two of the three triple members still "
        f"fall short of 'all of (table bucket arn, namespace, table name) together'"
    )

    by_triple = {k: v for k, v in
                 s3t.get_table(tableBucketARN=arn, namespace=namespace, name=table).items()
                 if k != "ResponseMetadata"}
    by_arn = {k: v for k, v in s3t.get_table(tableArn=created["tableARN"]).items()
              if k != "ResponseMetadata"}
    assert by_triple["tableARN"] == created["tableARN"], (
        f"the triple form resolved to {by_triple['tableARN']!r}, expected the created table "
        f"{created['tableARN']!r}"
    )
    assert by_arn == by_triple, (
        f"the ARN form returned {by_arn!r} and the triple form {by_triple!r}; the two legal shapes "
        f"must project one record identically"
    )
if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
