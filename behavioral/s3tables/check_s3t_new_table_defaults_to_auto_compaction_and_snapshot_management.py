"""s3t-new-table-defaults-to-auto-compaction-and-snapshot-management."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3t-new-table-defaults-to-auto-compaction-and-snapshot-management"
GROUP = "s3tables-maintenance-config"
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
    """A table nobody configured defaults to compaction enabled (auto, 512 MiB) and snapshot
    management enabled (keep 1, 120h), with the bucket-scoped icebergUnreferencedFileRemoval
    absent; a put naming only `strategy` then merges over the untouched 512 MiB default.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(name=bucket)["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    namespace = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])
    table = "user_events_with_sort_compaction"
    created = s3t.create_table(
        tableBucketARN=arn, namespace=namespace, name=table, format="ICEBERG", metadata=_SCHEMA
    )

    got = s3t.get_table_maintenance_configuration(
        tableBucketARN=arn, namespace=namespace, name=table
    )
    assert got["tableARN"] == created["tableARN"], (
        f"GetTableMaintenanceConfiguration echoed tableARN {got['tableARN']!r}, expected the ARN "
        f"CreateTable returned, {created['tableARN']!r}"
    )

    config = got["configuration"]
    assert set(config) == {"icebergCompaction", "icebergSnapshotManagement"}, (
        f"a table's maintenance configuration carries the two table-scoped kinds; this one has "
        f"{sorted(config)!r}. icebergUnreferencedFileRemoval is bucket-scoped and must stay absent "
        f"here, because a table-level put of it is refused"
    )
    assert config["icebergCompaction"]["status"] == "enabled", (
        f"compaction status defaulted to "
        f"{config['icebergCompaction']['status']!r}, expected 'enabled'"
    )
    assert config["icebergCompaction"]["settings"] == {
        "icebergCompaction": {"targetFileSizeMB": 512, "strategy": "auto"}
    }, (
        f"the default compaction settings came back "
        f"{config['icebergCompaction']['settings']!r}; real S3 Tables nests the kind name a second "
        f"time inside `settings` and defaults to a 512 MiB auto strategy"
    )
    assert config["icebergSnapshotManagement"]["status"] == "enabled", (
        f"snapshot-management status defaulted to "
        f"{config['icebergSnapshotManagement']['status']!r}, expected 'enabled'"
    )
    assert config["icebergSnapshotManagement"]["settings"] == {
        "icebergSnapshotManagement": {"minSnapshotsToKeep": 1, "maxSnapshotAgeHours": 120}
    }, (
        f"the default snapshot-management settings came back "
        f"{config['icebergSnapshotManagement']['settings']!r}, expected one snapshot kept for 120 "
        f"hours under a doubly-nested kind key"
    )

    s3t.put_table_maintenance_configuration(
        tableBucketARN=arn,
        namespace=namespace,
        name=table,
        type="icebergCompaction",
        value={"status": "enabled", "settings": {"icebergCompaction": {"strategy": "binpack"}}},
    )
    merged = s3t.get_table_maintenance_configuration(
        tableBucketARN=arn, namespace=namespace, name=table
    )["configuration"]["icebergCompaction"]
    assert merged["settings"] == {
        "icebergCompaction": {"strategy": "binpack", "targetFileSizeMB": 512}
    }, (
        f"a put naming only `strategy` left settings at {merged['settings']!r}; real S3 Tables "
        f"merges the omitted field over the untouched 512 MiB default rather than clearing it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
