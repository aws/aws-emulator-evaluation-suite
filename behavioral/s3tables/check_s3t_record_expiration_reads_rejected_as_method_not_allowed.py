"""s3t-record-expiration-reads-rejected-as-method-not-allowed."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3t-record-expiration-reads-rejected-as-method-not-allowed"
GROUP = "s3tables-estate-config"
SERVICES = ["s3tables"]

#: An Iceberg schema for the table under test, as a CreateTable `metadata` argument.
_SCHEMA = {
    "iceberg": {
        "schema": {
            "fields": [
                {"name": "user_id", "type": "string", "required": True},
                {"name": "event_type", "type": "string", "required": True},
                {"name": "event_timestamp", "type": "long", "required": True},
                {"name": "session_id", "type": "string", "required": False},
            ]
        }
    }
}

def _paginate(client, op, key, **kwargs):
    """Every page of a list op; a single page is never the whole answer."""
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
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(
        f"the call was expected to be rejected but succeeded, returning {result!r}"
    )


MSG_NOT_ALLOWED = "Table record expiration configuration API calls to this table are not allowed"


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """GetTableRecordExpirationConfiguration on a customer-created Iceberg table is refused with
    `MethodNotAllowedException` -- not NotFound or AccessDenied -- because the surface never
    applies to this kind of table, while the same table's maintenance configuration reads back.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(
        name=bucket, tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-s3t"}
    )["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    namespace = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])
    table = "user_events_with_sort_compaction"
    created = s3t.create_table(
        tableBucketARN=arn,
        namespace=namespace,
        name=table,
        format="ICEBERG",
        metadata=_SCHEMA,
        tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-s3t"},
    )

    described = s3t.get_table(tableArn=created["tableARN"])
    assert described["type"] == "customer", (
        f"the table reports type {described['type']!r}; the refusal below is specific to a "
        f"customer-created table, so the control must establish that first"
    )

    code, message = _error(
        s3t.get_table_record_expiration_configuration, tableArn=created["tableARN"]
    )
    assert (code, message) == ("MethodNotAllowedException", MSG_NOT_ALLOWED), (
        f"reading the record expiration configuration of a customer Iceberg table was refused with "
        f"{(code, message)!r}; real S3 Tables answers "
        f"('MethodNotAllowedException', {MSG_NOT_ALLOWED!r}), because the surface does not apply "
        f"to this kind of table rather than being missing or forbidden"
    )

    control = s3t.get_table_maintenance_configuration(
        tableBucketARN=arn, namespace=namespace, name=table
    )["configuration"]
    assert set(control) == {"icebergCompaction", "icebergSnapshotManagement"}, (
        f"the control read of the same table's maintenance configuration returned "
        f"{sorted(control)!r}; the table is reachable and the caller is authorized, so the refusal "
        f"above is about the operation and nothing else"
    )
if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
