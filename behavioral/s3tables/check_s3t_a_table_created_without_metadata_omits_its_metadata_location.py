"""s3t-a-table-created-without-metadata-omits-its-metadata-location."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3t-a-table-created-without-metadata-omits-its-metadata-location"
GROUP = "s3tables-estate-config"
SERVICES = ["s3tables"]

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
    """A table created with no `metadata` argument gets a warehouse location but NO
    `metadataLocation`: no Iceberg metadata file was ever written. A sibling table created WITH a
    schema has one, rooted under its own warehouse location, proving the field is implemented.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(
        name=bucket, tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-s3t"}
    )["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    namespace = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])

    with_schema = "user_events_with_sort_compaction"
    without_schema = "user_events_without_compaction"
    s3t.create_table(
        tableBucketARN=arn, namespace=namespace, name=with_schema, format="ICEBERG",
        metadata=_SCHEMA,
    )
    s3t.create_table(
        tableBucketARN=arn, namespace=namespace, name=without_schema, format="ICEBERG",
    )

    seeded = s3t.get_table(tableBucketARN=arn, namespace=namespace, name=with_schema)
    bare = s3t.get_table(tableBucketARN=arn, namespace=namespace, name=without_schema)

    # The barrier: the schema-bearing sibling proves the field is implemented and populated.
    assert "metadataLocation" in seeded, (
        f"the table created WITH an Iceberg schema reports no metadataLocation; its projection is "
        f"{sorted(seeded)!r}, so the absence on its sibling would grade nothing"
    )
    assert seeded["metadataLocation"].startswith(seeded["warehouseLocation"] + "/metadata/"), (
        f"metadataLocation {seeded['metadataLocation']!r} is not rooted under the table's own "
        f"warehouseLocation {seeded['warehouseLocation']!r}"
    )
    assert seeded["metadataLocation"].endswith(".metadata.json"), (
        f"metadataLocation {seeded['metadataLocation']!r} does not name an Iceberg metadata file"
    )

    # The claim: no schema, no metadata file, and the field is absent rather than empty.
    assert "metadataLocation" not in bare, (
        f"the table created with no metadata reports metadataLocation "
        f"{bare.get('metadataLocation')!r}; no Iceberg metadata file was written, so the key must "
        f"be absent"
    )
    assert bare["warehouseLocation"].endswith("--table-s3"), (
        f"the metadata-less table reports warehouseLocation {bare['warehouseLocation']!r}; a table "
        f"always gets its own warehouse even with no schema"
    )
    assert bare["format"] == "ICEBERG", (
        f"the metadata-less table reports format {bare['format']!r}, expected the ICEBERG that was "
        f"sent"
    )
    assert bare["warehouseLocation"] != seeded["warehouseLocation"], (
        f"both tables report the same warehouseLocation {bare['warehouseLocation']!r}; each table "
        f"gets its own"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
