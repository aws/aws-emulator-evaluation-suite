"""s3t-bucket-unreferenced-file-removal-defaults-then-survives-a-put."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3t-bucket-unreferenced-file-removal-defaults-then-survives-a-put"
GROUP = "s3tables-maintenance-config"
SERVICES = ["s3tables"]


def _paginate(client, op, key, **kwargs):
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


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A table bucket's maintenance configuration holds exactly ONE kind — unreferenced-file
    removal, enabled at three and ten days by default — and a put that changes both numbers stays
    disjoint, in both directions, from a table maintained at the same time in the same bucket.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(
        name=bucket, tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-s3t"}
    )["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    got = s3t.get_table_bucket_maintenance_configuration(tableBucketARN=arn)
    assert got["tableBucketARN"] == arn, (
        f"the response echoed tableBucketARN {got['tableBucketARN']!r}, expected {arn!r}"
    )
    config = got["configuration"]
    assert set(config) == {"icebergUnreferencedFileRemoval"}, (
        f"a bucket's maintenance configuration carries only the bucket-scoped kind; this one has "
        f"{sorted(config)!r}. icebergCompaction and icebergSnapshotManagement are table-scoped and "
        f"must stay absent here"
    )
    assert config["icebergUnreferencedFileRemoval"]["status"] == "enabled", (
        f"status defaulted to {config['icebergUnreferencedFileRemoval']['status']!r}, expected "
        f"'enabled'"
    )
    assert config["icebergUnreferencedFileRemoval"]["settings"] == {
        "icebergUnreferencedFileRemoval": {"unreferencedDays": 3, "nonCurrentDays": 10}
    }, (
        f"the default settings came back "
        f"{config['icebergUnreferencedFileRemoval']['settings']!r}, expected three and ten days "
        f"under a doubly-nested kind key"
    )

    namespace = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])
    table = ctx.unique_name("sim2real_tbl_")
    s3t.create_table(tableBucketARN=arn, namespace=namespace, name=table, format="ICEBERG")

    s3t.put_table_bucket_maintenance_configuration(
        tableBucketARN=arn,
        type="icebergUnreferencedFileRemoval",
        value={
            "status": "enabled",
            "settings": {
                "icebergUnreferencedFileRemoval": {"unreferencedDays": 7, "nonCurrentDays": 14}
            },
        },
    )
    s3t.put_table_maintenance_configuration(
        tableBucketARN=arn,
        namespace=namespace,
        name=table,
        type="icebergCompaction",
        value={"status": "disabled"},
    )

    after_bucket = s3t.get_table_bucket_maintenance_configuration(tableBucketARN=arn)[
        "configuration"
    ]
    assert set(after_bucket) == {"icebergUnreferencedFileRemoval"}, (
        f"after a put on the table living in this bucket, the bucket's own set of kinds read "
        f"{sorted(after_bucket)!r}; it must stay disjoint from the table's icebergCompaction and "
        f"icebergSnapshotManagement"
    )
    assert after_bucket["icebergUnreferencedFileRemoval"]["settings"] == {
        "icebergUnreferencedFileRemoval": {"unreferencedDays": 7, "nonCurrentDays": 14}
    }, (
        f"after the put the settings read "
        f"{after_bucket['icebergUnreferencedFileRemoval']['settings']!r}, expected the seven and "
        f"fourteen days that were sent"
    )

    after_table = s3t.get_table_maintenance_configuration(
        tableBucketARN=arn, namespace=namespace, name=table
    )["configuration"]
    assert "icebergUnreferencedFileRemoval" not in after_table, (
        f"the bucket-level put leaked into the table's own configuration: {sorted(after_table)!r}"
    )
    assert after_table["icebergCompaction"]["status"] == "disabled", (
        f"the table-level put did not take: {after_table.get('icebergCompaction')!r}, expected "
        f"status 'disabled'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
