"""s3t-uppercase-and-hyphenated-table-names-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3t-uppercase-and-hyphenated-table-names-rejected"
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
    """The AWS (code, message) a call raises. Raises if the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn(*args, **kwargs)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(
        f"the call was expected to be rejected but succeeded, returning {result!r}"
    )


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A table name with an uppercase letter and one with a hyphen are each rejected with
    BadRequestException and its exact message; GetTable on the rejected name then reports
    NotFoundException, and the valid underscore spelling is accepted and lists alone afterward.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(
        name=bucket, tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-s3t"}
    )["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    namespace = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])

    for rejected in ("User_Events_With_Sort_Compaction", "user-events-with-sort-compaction"):
        code, message = _error(
            s3t.create_table,
            tableBucketARN=arn,
            namespace=namespace,
            name=rejected,
            format="ICEBERG",
        )
        assert code == "BadRequestException", (
            f"creating a table named {rejected!r} was rejected with {code!r}; real S3 Tables "
            f"answers BadRequestException for a name outside lowercase, digits and underscore"
        )
        assert message == "The specified table name is not valid.", message

    get_code, get_message = _error(
        s3t.get_table,
        tableBucketARN=arn,
        namespace=namespace,
        name="User_Events_With_Sort_Compaction",
    )
    assert get_code == "NotFoundException", (
        f"GetTable on the rejected name was answered with {get_code!r}; a table whose create was "
        f"refused for its name never landed, so the lookup reports NotFoundException rather than "
        f"re-running CreateTable's own name validation"
    )
    assert get_message == "The specified table does not exist.", get_message

    accepted = "user_events_with_sort_compaction"
    s3t.create_table(
        tableBucketARN=arn, namespace=namespace, name=accepted, format="ICEBERG"
    )
    names = sorted(
        t["name"] for t in _settle(
            lambda: _paginate(s3t, "list_tables", "tables", tableBucketARN=arn),
            1,
            "ListTables after two refusals and one accepted create",
        )
    )
    assert names == [accepted], (
        f"the bucket lists {names!r}; only the underscore spelling was accepted, so the two "
        f"rejected names must leave no table behind"
    )
if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
