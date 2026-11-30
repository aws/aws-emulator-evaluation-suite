"""s3t-list-tables-paginates-by-continuation-token-and-filters-by-prefix."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3t-list-tables-paginates-by-continuation-token-and-filters-by-prefix"
GROUP = "s3tables-estate-config"
SERVICES = ["s3tables"]

def _paginate(client, op, key, **kwargs):
    """Every page of a list op, following its continuation token to the end."""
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


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c2")
def run(ctx) -> None:
    """ListTables over five tables at `maxTables=2` returns pages of 2, 2 and 1, hands back a
    continuation token on every page but the last, and covers each table exactly once across the
    pages; `prefix` narrows the same listing to just the matching names without needing the token.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(
        name=bucket, tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-s3t"}
    )["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    namespace = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])

    planned = [
        "user_events_with_sort_compaction",
        "user_events_without_compaction",
        "page_filler_one",
        "page_filler_two",
        "page_filler_three",
    ]
    for table in planned:
        s3t.create_table(
            tableBucketARN=arn, namespace=namespace, name=table, format="ICEBERG"
        )

    _settle(
        lambda: _paginate(s3t, "list_tables", "tables", tableBucketARN=arn),
        len(planned),
        "ListTables after seeding the five tables",
    )

    pages, token = [], None
    while True:
        extra = {"continuationToken": token} if token else {}
        page = s3t.list_tables(tableBucketARN=arn, maxTables=2, **extra)
        pages.append([t["name"] for t in page.get("tables") or []])
        token = page.get("continuationToken")
        if not token:
            assert len(pages) <= len(planned) + 1, "the token never cleared"
            break

    assert [len(p) for p in pages] == [2, 2, 1], (
        f"five tables at maxTables=2 paged as {[len(p) for p in pages]!r}, expected [2, 2, 1]; the "
        f"pages were {pages!r}"
    )
    flattened = [name for page in pages for name in page]
    assert sorted(flattened) == sorted(planned), (
        f"the pages together enumerate {sorted(flattened)!r}, expected {sorted(planned)!r}"
    )
    assert len(set(flattened)) == len(flattened), (
        f"a table appears on more than one page: {flattened!r}"
    )

    # The same boundary through botocore's own paginator, which drives the token for the caller.
    assert s3t.can_paginate("list_tables") is True, (
        f"botocore reports can_paginate('list_tables') = "
        f"{s3t.can_paginate('list_tables')!r}; the comparison below needs the paginator"
    )
    paginated = [
        [t["name"] for t in page.get("tables") or []]
        for page in s3t.get_paginator("list_tables").paginate(
            tableBucketARN=arn, PaginationConfig={"PageSize": 2}
        )
    ]
    assert paginated == pages, (
        f"the paginator produced pages {paginated!r} while the hand-rolled token loop produced "
        f"{pages!r}; both drive the same continuation token and must agree page for page"
    )

    filtered = _paginate(s3t, "list_tables", "tables", tableBucketARN=arn, prefix="user_events_")
    assert sorted(t["name"] for t in filtered) == sorted(planned[:2]), (
        f"the prefix 'user_events_' selected {sorted(t['name'] for t in filtered)!r}, expected "
        f"{sorted(planned[:2])!r}"
    )
    none_matching = _paginate(
        s3t, "list_tables", "tables", tableBucketARN=arn, prefix="no_such_prefix_"
    )
    assert none_matching == [], (
        f"a prefix matching nothing returned {none_matching!r}; it must select no tables rather "
        f"than fall back to all of them"
    )
if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
