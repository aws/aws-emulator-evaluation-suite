"""table-warehouse-location-serves-object-writes-and-metadata-reads."""

from __future__ import annotations

import json
import re
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "table-warehouse-location-serves-object-writes-and-metadata-reads"
GROUP = "table-storage"
SERVICES = ["s3", "s3tables"]

_COLUMNS = [{"name": "sku", "type": "string", "required": True}, {"name": "qty", "type": "int"}]
_ROW = b'{"sku": "A-1", "qty": 3}\n'


def _keep_unless_gone(undo, *gone_codes):
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetTable's warehouseLocation is an S3 bucket that stores and serves a file written under data/,
    and its metadataLocation is a readable object there describing the table's own schema.
    """
    s3t = ctx.client("s3tables")
    s3 = ctx.client("s3")
    arn = s3t.create_table_bucket(
        name=ctx.unique_name("sim2real-whobj-"), tags={"sim2real": "warehouse-objects"}
    )["arn"]
    ctx.on_cleanup(_keep_unless_gone(lambda: s3t.delete_table_bucket(tableBucketARN=arn), "NotFoundException"))
    assert re.fullmatch(r"arn:aws[-a-z0-9]*:s3tables:[-a-z0-9]+:[0-9]{12}:bucket/[a-z0-9_-]{3,63}", arn), (
        f"CreateTableBucket ARN has unexpected shape: {arn!r}"
    )

    s3t.create_namespace(tableBucketARN=arn, namespace=["inventory"])
    ctx.on_cleanup(_keep_unless_gone(
        lambda: s3t.delete_namespace(tableBucketARN=arn, namespace="inventory"), "NotFoundException"
    ))
    s3t.create_table(
        tableBucketARN=arn, namespace="inventory", name="stock", format="ICEBERG",
        metadata={"iceberg": {"schema": {"fields": _COLUMNS}}},
    )
    remove_table = _keep_unless_gone(
        lambda: s3t.delete_table(tableBucketARN=arn, namespace="inventory", name="stock"),
        "NotFoundException",
    )
    ctx.on_cleanup(remove_table)

    table = s3t.get_table(tableBucketARN=arn, namespace="inventory", name="stock")
    warehouse, metadata_at = table["warehouseLocation"], table["metadataLocation"]
    assert re.fullmatch(r"s3://[a-z0-9-]+--table-s3", warehouse), (
        f"warehouseLocation has unexpected shape: {warehouse!r}"
    )
    assert re.fullmatch(re.escape(warehouse) + r"/metadata/[^/]+\.metadata\.json", metadata_at), (
        f"metadataLocation {metadata_at!r} is not a metadata JSON object under the warehouse location"
    )
    bucket = urlparse(warehouse).netloc

    key = "data/stock-batch-1.json"
    put = s3.put_object(Bucket=bucket, Key=key, Body=_ROW)
    # Objects in the warehouse are removed with their table.
    ctx.on_cleanup(remove_table)
    assert put["ResponseMetadata"]["HTTPStatusCode"] == 200, f"PutObject answered {put['ResponseMetadata']!r}"

    head = s3.head_object(Bucket=bucket, Key=key)
    assert (head["ContentLength"], head["ETag"]) == (len(_ROW), put["ETag"]), (
        f"HeadObject reports length {head['ContentLength']!r} and ETag {head['ETag']!r}; PutObject "
        f"wrote {len(_ROW)} bytes with ETag {put['ETag']!r}"
    )
    read = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert read == _ROW, f"GetObject returned {read!r}, expected the {len(_ROW)} bytes written"

    meta_key = urlparse(metadata_at).path.lstrip("/")
    meta_head = s3.head_object(Bucket=bucket, Key=meta_key)
    assert meta_head["ResponseMetadata"]["HTTPStatusCode"] == 200 and meta_head["ContentLength"] > 0, (
        f"HeadObject on the metadata object answered {meta_head['ResponseMetadata']['HTTPStatusCode']!r} "
        f"with length {meta_head['ContentLength']!r}"
    )
    document = json.loads(s3.get_object(Bucket=bucket, Key=meta_key)["Body"].read())
    assert document["location"] == warehouse, (
        f"the metadata file names location {document['location']!r}, not the warehouse {warehouse!r}"
    )
    columns = [(f["name"], f["type"], f["required"]) for f in document["schemas"][0]["fields"]]
    expected = [(c["name"], c["type"], c.get("required", False)) for c in _COLUMNS]
    assert columns == expected, f"the metadata file's schema is {columns!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
