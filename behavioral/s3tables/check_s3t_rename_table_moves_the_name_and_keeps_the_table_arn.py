"""s3t-rename-table-moves-the-name-and-keeps-the-table-arn."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3t-rename-table-moves-the-name-and-keeps-the-table-arn"
GROUP = "s3tables-estate-config"
SERVICES = ["s3tables"]

#: A small Iceberg schema for CreateTable's metadata argument.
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
    """Every page of a list op: a listing may be split across pages, so the first is not the answer."""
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

def _error(fn, *args, **kwargs) -> tuple[str, str | None]:
    """The AWS (code, message) a call raises. Raises if the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn(*args, **kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(
        f"the call was expected to be rejected but succeeded, returning {result!r}"
    )


@tags("axis:happy-path", "concern:representation", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """Renaming a table keeps its ARN, warehouse location and metadata pointer, stamps
    `modifiedBy`/`modifiedAt`, and leaves the OLD name answering `NotFoundException`; a rename
    onto a name already in use is refused with `ConflictException` and changes nothing.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(
        name=bucket, tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-s3t-"}
    )["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    namespace = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])
    original = "user_events_with_sort_compaction"
    occupied = "user_events_without_compaction"
    created = s3t.create_table(
        tableBucketARN=arn, namespace=namespace, name=original, format="ICEBERG",
        metadata=_SCHEMA,
        tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-s3t-"},
    )
    s3t.create_table(
        tableBucketARN=arn, namespace=namespace, name=occupied, format="ICEBERG",
        tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-s3t-"},
    )
    before = s3t.get_table(tableBucketARN=arn, namespace=namespace, name=original)
    assert "modifiedBy" not in before, (
        f"a table that has never been modified already reports modifiedBy "
        f"{before.get('modifiedBy')!r}; the key appearing is part of what the rename is graded on"
    )

    conflict = _error(
        s3t.rename_table,
        tableBucketARN=arn,
        namespace=namespace,
        name=original,
        newName=occupied,
    )
    assert conflict == (
        "ConflictException",
        "A table with an identical name already exists in the namespace.",
    ), (
        f"renaming onto the in-use name {occupied!r} answered {conflict!r}, expected "
        f"('ConflictException', 'A table with an identical name already exists in the "
        f"namespace.')"
    )
    assert sorted(
        t["name"] for t in _settle(
            lambda: _paginate(s3t, "list_tables", "tables", tableBucketARN=arn),
            2,
            "ListTables after the refused rename",
        )
    ) == sorted([occupied, original]), "the refused rename changed the set of table names"

    renamed = "user_events_sorted"
    s3t.rename_table(
        tableBucketARN=arn, namespace=namespace, name=original, newName=renamed
    )
    after = s3t.get_table(tableBucketARN=arn, namespace=namespace, name=renamed)

    assert after["tableARN"] == created["tableARN"], (
        f"after the rename the table reports ARN {after['tableARN']!r}, expected the unchanged "
        f"{created['tableARN']!r} — a rename moves a name, not an identity"
    )
    assert after["warehouseLocation"] == before["warehouseLocation"], (
        f"the warehouse location changed from {before['warehouseLocation']!r} to "
        f"{after['warehouseLocation']!r}; the table's data did not move"
    )
    assert after["metadataLocation"] == before["metadataLocation"], (
        f"the metadata pointer changed from {before['metadataLocation']!r} to "
        f"{after['metadataLocation']!r}; a rename writes no Iceberg metadata"
    )
    assert after["modifiedBy"] == ctx.account, (
        f"modifiedBy came back {after.get('modifiedBy')!r}, expected the calling account "
        f"{ctx.account!r} — the key must appear now that the table has been modified"
    )
    assert after["modifiedAt"] > after["createdAt"], (
        f"modifiedAt {after['modifiedAt']!r} is not after createdAt {after['createdAt']!r}"
    )

    gone = _error(s3t.get_table, tableBucketARN=arn, namespace=namespace, name=original)
    assert gone == ("NotFoundException", "The specified table does not exist."), (
        f"the old name {original!r} answered {gone!r}, expected ('NotFoundException', "
        f"'The specified table does not exist.'); the rename must move the name rather than "
        f"copy the record"
    )
if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
