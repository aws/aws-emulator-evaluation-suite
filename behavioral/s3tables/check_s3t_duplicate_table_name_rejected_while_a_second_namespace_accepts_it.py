"""s3t-duplicate-table-name-rejected-while-a-second-namespace-accepts-it."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3t-duplicate-table-name-rejected-while-a-second-namespace-accepts-it"
GROUP = "s3tables-estate-config"
SERVICES = ["s3tables"]

#: The Iceberg schema the table declares, passed as an SDK argument.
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
    """Every page of a list op; a listing can span more than one."""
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

@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """Creating a second table with a name already taken in the SAME namespace is rejected with
    `ConflictException`; the identical name in a sibling namespace of the same bucket is accepted,
    so the bucket lists exactly one table per namespace, never a duplicate or a stray third.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(
        name=bucket, tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-s3t-"}
    )["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    first = ctx.unique_name("sim2real_ns_a_")
    second = ctx.unique_name("sim2real_ns_b_")
    for namespace in (first, second):
        s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])

    table = "user_events_with_sort_compaction"
    original = s3t.create_table(
        tableBucketARN=arn, namespace=first, name=table, format="ICEBERG", metadata=_SCHEMA
    )

    try:
        dup = s3t.create_table(
            tableBucketARN=arn, namespace=first, name=table, format="ICEBERG", metadata=_SCHEMA
        )
        raise AssertionError(
            f"re-creating {table!r} in namespace {first!r} was expected to be rejected but "
            f"succeeded, returning {dup!r}"
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    expected = (
        "ConflictException",
        "A table with an identical name already exists in the namespace.",
    )
    assert got == expected, (
        f"re-creating {table!r} in namespace {first!r} answered {got!r}; real S3 Tables answers "
        f"{expected!r} for a duplicate name inside one namespace"
    )

    in_first = _settle(
        lambda: [t for t in _paginate(s3t, "list_tables", "tables", tableBucketARN=arn)
                 if t["namespace"] == [first]],
        1,
        f"ListTables filtered to namespace {first!r} after the refused duplicate",
    )
    assert len(in_first) == 1, (
        f"after the refusal namespace {first!r} holds {len(in_first)} tables, expected the one that "
        f"was created: {[t['name'] for t in in_first]!r}"
    )
    assert in_first[0]["tableARN"] == original["tableARN"], (
        f"the surviving table reports ARN {in_first[0]['tableARN']!r}, expected the original "
        f"{original['tableARN']!r} — the refused create must not have replaced it"
    )

    sibling = s3t.create_table(
        tableBucketARN=arn, namespace=second, name=table, format="ICEBERG", metadata=_SCHEMA
    )
    assert sibling["tableARN"] != original["tableARN"], (
        f"the same table name in namespace {second!r} returned ARN {sibling['tableARN']!r}, the "
        f"same as the one in {first!r}; two namespaces hold two distinct tables"
    )
    both = sorted(
        (t["namespace"][0], t["name"])
        for t in _settle(
            lambda: _paginate(s3t, "list_tables", "tables", tableBucketARN=arn),
            2,
            "ListTables after the sibling namespace accepted the same name",
        )
    )
    assert both == sorted([(first, table), (second, table)]), (
        f"the bucket enumerates {both!r}, expected the same name once per namespace"
    )
if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
