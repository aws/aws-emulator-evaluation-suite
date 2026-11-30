"""s3t-encryption-and-storage-class-defaults-descend-from-bucket-to-table."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3t-encryption-and-storage-class-defaults-descend-from-bucket-to-table"
GROUP = "s3tables-estate-config"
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
    """A bucket created with no encryption and no storage class reports SSE-S3 (`AES256`) and
    `STANDARD`, with `kmsKeyArn` ABSENT — and a table created under it inherits both without the
    caller mentioning either.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(name=bucket, tags={"sim2real:managed": "true"})["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    namespace = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])
    table = "user_events_with_sort_compaction"
    s3t.create_table(
        tableBucketARN=arn,
        namespace=namespace,
        name=table,
        format="ICEBERG",
        tags={"sim2real:managed": "true"},
    )

    bucket_enc = s3t.get_table_bucket_encryption(tableBucketARN=arn)["encryptionConfiguration"]
    assert bucket_enc == {"sseAlgorithm": "AES256"}, (
        f"the bucket's default encryption reads {bucket_enc!r}; S3 Tables defaults to SSE-S3 and "
        f"reports no kmsKeyArn, because none was requested"
    )

    bucket_sc = s3t.get_table_bucket_storage_class(tableBucketARN=arn)[
        "storageClassConfiguration"
    ]
    assert bucket_sc == {"storageClass": "STANDARD"}, (
        f"the bucket's default storage class reads {bucket_sc!r}, expected STANDARD"
    )

    table_enc = s3t.get_table_encryption(
        tableBucketARN=arn, namespace=namespace, name=table
    )["encryptionConfiguration"]
    assert table_enc == bucket_enc, (
        f"the table reports encryption {table_enc!r} while its bucket reports {bucket_enc!r}; the "
        f"table declared none, so it must inherit the bucket's"
    )

    table_sc = s3t.get_table_storage_class(
        tableBucketARN=arn, namespace=namespace, name=table
    )["storageClassConfiguration"]
    assert table_sc == bucket_sc, (
        f"the table reports storage class {table_sc!r} while its bucket reports {bucket_sc!r}; the "
        f"table declared none, so it must inherit the bucket's"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
