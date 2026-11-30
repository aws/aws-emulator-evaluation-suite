"""s3t-table-bucket-identity-matches-the-listing-row."""

from __future__ import annotations

import time
import uuid as _uuid

from behavioral_harness import tags

CHECK = "s3t-table-bucket-identity-matches-the-listing-row"
GROUP = "s3tables-estate-config"
SERVICES = ["s3tables"]


def _drain_and_delete(ctx, arn):
    """Teardown for one table bucket: empty it, then delete it.

    S3 Tables refuses to delete a non-empty bucket or namespace, so the single registration has to
    walk the children. Registered immediately after the bucket is created, so nothing it owns can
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


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A table bucket's GetTableBucket projection is byte-for-byte the row ListTableBuckets
    returns for it, and both carry the derived identity the caller never sent: the account-scoped
    ARN, a UUID bucket id, a timezone-aware creation stamp and type `customer`.
    """
    s3t = ctx.client("s3tables")
    name = ctx.unique_name("sim2real-s3t-")

    created = s3t.create_table_bucket(
        name=name, tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-s3t"}
    )
    ctx.on_cleanup(_drain_and_delete(ctx, created["arn"]))

    expected_arn = f"arn:aws:s3tables:{ctx.region}:{ctx.account}:bucket/{name}"
    assert created["arn"] == expected_arn, (
        f"CreateTableBucket returned arn {created['arn']!r}, expected the account-scoped "
        f"{expected_arn!r}"
    )

    described = {k: v for k, v in s3t.get_table_bucket(tableBucketARN=created["arn"]).items()
                 if k != "ResponseMetadata"}

    assert described["name"] == name, (
        f"GetTableBucket returned name {described['name']!r}, expected {name!r}"
    )
    assert described["arn"] == expected_arn, (
        f"GetTableBucket returned arn {described['arn']!r}, expected {expected_arn!r}"
    )
    assert described["ownerAccountId"] == ctx.account, (
        f"ownerAccountId came back {described['ownerAccountId']!r}; the bucket was created by "
        f"account {ctx.account!r} and the caller never sent an owner"
    )
    assert described["type"] == "customer", (
        f"type came back {described['type']!r}; a bucket the customer created reports 'customer', "
        f"which is what distinguishes it from a service-managed one"
    )
    assert described["createdAt"].tzinfo is not None, (
        f"createdAt {described['createdAt']!r} carries no timezone"
    )
    assert str(_uuid.UUID(described["tableBucketId"])) == described["tableBucketId"], (
        f"tableBucketId {described['tableBucketId']!r} is not the canonical form of a UUID"
    )

    rows = _settle(
        lambda: [b for b in _paginate(s3t, "list_table_buckets", "tableBuckets", prefix=name)
                 if b["name"] == name],
        1,
        f"ListTableBuckets filtered to prefix {name!r}",
    )
    assert len(rows) == 1, (
        f"ListTableBuckets filtered to prefix {name!r} returned {len(rows)} rows, expected exactly "
        f"one: {rows!r}"
    )
    assert rows[0] == described, (
        f"the listing row and the GetTableBucket projection disagree; listing gave {rows[0]!r} and "
        f"the read gave {described!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
