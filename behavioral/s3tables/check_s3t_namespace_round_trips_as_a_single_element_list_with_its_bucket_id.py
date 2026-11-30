"""s3t-namespace-round-trips-as-a-single-element-list-with-its-bucket-id."""

from __future__ import annotations

import time
import uuid as _uuid

from behavioral_harness import tags

CHECK = "s3t-namespace-round-trips-as-a-single-element-list-with-its-bucket-id"
GROUP = "s3tables-estate-config"
SERVICES = ["s3tables"]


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
    """Teardown for one table bucket: empty it, then delete it."""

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


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A namespace is sent as a one-element LIST and comes back as one from CreateNamespace,
    GetNamespace and ListNamespaces alike, and the namespace a read returns carries the owning
    bucket's own `tableBucketId` — the join the API never asks the caller for.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    created_bucket = s3t.create_table_bucket(name=bucket, tags={"sim2real:managed": "true"})
    arn = created_bucket["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    bucket_id = s3t.get_table_bucket(tableBucketARN=arn)["tableBucketId"]
    namespace = ctx.unique_name("sim2real_ns_")

    created = s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])
    assert created["namespace"] == [namespace], (
        f"CreateNamespace echoed namespace {created['namespace']!r}, expected the one-element list "
        f"{[namespace]!r}"
    )
    assert created["tableBucketARN"] == arn, (
        f"CreateNamespace echoed tableBucketARN {created['tableBucketARN']!r}, expected {arn!r}"
    )

    described = {k: v for k, v in s3t.get_namespace(tableBucketARN=arn, namespace=namespace).items()
                 if k != "ResponseMetadata"}

    assert described["namespace"] == [namespace], (
        f"GetNamespace returned namespace {described['namespace']!r}; the string form was sent and "
        f"the list form must come back"
    )
    assert described["createdBy"] == ctx.account, (
        f"createdBy came back {described['createdBy']!r}, expected the calling account "
        f"{ctx.account!r}"
    )
    assert described["ownerAccountId"] == ctx.account, (
        f"ownerAccountId came back {described['ownerAccountId']!r}, expected {ctx.account!r}"
    )
    assert described["tableBucketId"] == bucket_id, (
        f"the namespace reports tableBucketId {described['tableBucketId']!r} but its bucket reports "
        f"{bucket_id!r} — the two reads disagree about which bucket holds it"
    )
    assert str(_uuid.UUID(described["namespaceId"])) == described["namespaceId"], (
        f"namespaceId {described['namespaceId']!r} is not the canonical form of a UUID"
    )
    assert described["createdAt"].tzinfo is not None, (
        f"createdAt {described['createdAt']!r} carries no timezone"
    )

    rows = _settle(
        lambda: [n for n in _paginate(s3t, "list_namespaces", "namespaces", tableBucketARN=arn)
                 if n["namespace"] == [namespace]],
        1,
        f"ListNamespaces filtered to {namespace!r}",
    )
    assert len(rows) == 1, (
        f"ListNamespaces returned {len(rows)} rows for {namespace!r}, expected exactly one: "
        f"{rows!r}"
    )
    assert rows[0] == described, (
        f"the listing row and the GetNamespace projection disagree; listing gave {rows[0]!r} and "
        f"the read gave {described!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
