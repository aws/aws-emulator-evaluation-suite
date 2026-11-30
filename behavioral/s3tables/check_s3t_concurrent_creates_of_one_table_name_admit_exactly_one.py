"""s3t-concurrent-creates-of-one-table-name-admit-exactly-one."""

from __future__ import annotations

import concurrent.futures
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3t-concurrent-creates-of-one-table-name-admit-exactly-one"
GROUP = "s3tables-concurrency"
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
    """Every page of a list op, not just the first."""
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
    """Four threads racing to create the SAME table name in one namespace end with exactly one
    success and three `ConflictException`s, and the namespace holds exactly one table whose ARN is
    the one the winning call returned — the atomicity a read-then-write create cannot guarantee.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(name=bucket, tags={"sim2real:managed": "true"})["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    namespace = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])
    table = "user_events_with_sort_compaction"

    def _attempt(_slot):
        try:
            return ("created", s3t.create_table(
                tableBucketARN=arn, namespace=namespace, name=table, format="ICEBERG",
                metadata=_SCHEMA,
            )["tableARN"])
        except ClientError as exc:
            return ("refused", exc.response["Error"]["Code"])

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(_attempt, range(4)))

    winners = [arn_value for kind, arn_value in outcomes if kind == "created"]
    refusals = [code for kind, code in outcomes if kind == "refused"]
    assert len(winners) == 1, (
        f"{len(winners)} of four concurrent creates of {table!r} succeeded, expected exactly one; "
        f"the outcomes were {outcomes!r}"
    )
    assert refusals == ["ConflictException"] * 3, (
        f"the losing calls were refused with {refusals!r}; real S3 Tables answers "
        f"ConflictException for every duplicate, with no other code and no silent success"
    )

    present = _settle(
        lambda: _paginate(s3t, "list_tables", "tables", tableBucketARN=arn),
        1,
        "ListTables after four concurrent creates of one name",
    )
    assert len(present) == 1, (
        f"after the race the namespace holds {len(present)} tables: "
        f"{[(t['name'], t['tableARN']) for t in present]!r}. Exactly one create was admitted, so "
        f"exactly one table may exist"
    )
    assert present[0]["tableARN"] == winners[0], (
        f"the surviving table reports ARN {present[0]['tableARN']!r} but the one call that "
        f"succeeded returned {winners[0]!r}"
    )
if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
