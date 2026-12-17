"""iceberg-add-schema-update-writes-a-successor-metadata-file-and-leaves-the-first-intact."""
from __future__ import annotations

import json
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iceberg-add-schema-update-writes-a-successor-metadata-file-and-leaves-the-first-intact"
GROUP = "iceberg-schema-evolution"
SERVICES = ["glue", "s3"]

_TAG = {"sim2real": "iceberg-add-schema-successor-metadata"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object Glue wrote under the bucket, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _read_json(s3, uri: str) -> dict:
    parsed = urlparse(uri)
    assert parsed.scheme == "s3", f"metadata location {uri!r} is not an s3:// URI"
    body = s3.get_object(Bucket=parsed.netloc, Key=parsed.path.lstrip("/"))["Body"].read()
    return json.loads(body)


def _fields(metadata: dict, schema_id: int) -> list[dict]:
    matches = [s for s in metadata["schemas"] if s["schema-id"] == schema_id]
    assert len(matches) == 1, (
        f"expected one schema with id {schema_id}, metadata lists "
        f"{[s['schema-id'] for s in metadata['schemas']]!r}"
    )
    return matches[0]["fields"]


def _field_names(metadata: dict, schema_id: int) -> list[str]:
    return [f["name"] for f in _fields(metadata, schema_id)]


def _poll_metadata_location(glue, db: str, table: str, not_equal: str, budget_s: float = 60.0):
    """GetTable until its metadata_location differs from ``not_equal``; raises on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        params = glue.get_table(DatabaseName=db, Name=table)["Table"].get("Parameters", {})
        loc = params.get("metadata_location")
        if loc and loc != not_equal:
            return params
        if time.monotonic() > deadline:
            raise AssertionError(
                f"metadata_location stayed {loc!r} for {budget_s}s after the schema update"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An Iceberg add-schema update through UpdateTable writes a new metadata.json to the table's S3
    location whose current schema has the added column, records the old file as previous, and leaves
    the old file's bytes in S3 unchanged, so readers pinned to it still see the original schema.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-ice-evo-")
    db = ctx.unique_name("sim2real_xsvc_iceevo_").replace("-", "_")
    table = "orders"

    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in _TAG.items()]}
    )

    glue.create_database(DatabaseInput={"Name": db}, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))

    location = f"s3://{bucket}/warehouse/{table}"
    glue.create_table(
        DatabaseName=db,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "StorageDescriptor": {
                "Location": location,
                "Columns": [
                    {"Name": "order_id", "Type": "bigint"},
                    {"Name": "status", "Type": "string"},
                ],
            },
        },
        OpenTableFormatInput={"IcebergInput": {"MetadataOperation": "CREATE", "Version": "2"}},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))

    first_params = glue.get_table(DatabaseName=db, Name=table)["Table"]["Parameters"]
    first_loc = first_params["metadata_location"]
    assert first_loc.startswith(f"{location}/metadata/"), (
        f"metadata_location {first_loc!r} is not under the table location's metadata/ prefix"
    )
    first = _read_json(s3, first_loc)
    first_bytes_schema = _field_names(first, first["current-schema-id"])
    assert first_bytes_schema == ["order_id", "status"], (
        f"created metadata lists fields {first_bytes_schema!r}, expected order_id and status"
    )

    glue.update_table(
        DatabaseName=db,
        Name=table,
        UpdateOpenTableFormatInput={
            "UpdateIcebergInput": {
                "UpdateIcebergTableInput": {
                    "Updates": [{
                        "Location": location,
                        "Schema": {
                            "SchemaId": 1,
                            "Type": "struct",
                            "Fields": [
                                {"Id": 1, "Name": "order_id", "Type": "long", "Required": True},
                                {"Id": 2, "Name": "status", "Type": "string", "Required": False},
                                {"Id": 3, "Name": "amount", "Type": "double", "Required": False},
                            ],
                        },
                    }]
                }
            }
        },
    )

    params = _poll_metadata_location(glue, db, table, first_loc)
    second_loc = params["metadata_location"]
    assert second_loc.startswith(f"{location}/metadata/"), (
        f"updated metadata_location {second_loc!r} left the table location's metadata/ prefix"
    )
    assert params.get("previous_metadata_location") == first_loc, (
        f"previous_metadata_location is {params.get('previous_metadata_location')!r}, "
        f"expected the first metadata file"
    )

    second = _read_json(s3, second_loc)
    current = _fields(second, second["current-schema-id"])
    names = [f["name"] for f in current]
    assert names == ["order_id", "status", "amount"], (
        f"current schema of the successor metadata lists {names!r}, expected the added amount"
    )
    added = current[2]
    assert (added["id"], added["type"], added["required"]) == (3, "double", False), (
        f"added amount field reads id {added['id']!r}, type {added['type']!r}, "
        f"required {added['required']!r}; expected id 3, type double, optional"
    )
    original = {f["name"]: (f["id"], f["type"]) for f in _fields(first, first["current-schema-id"])}
    kept = {f["name"]: (f["id"], f["type"]) for f in current[:2]}
    assert kept == original, (
        f"original fields read {kept!r} in the successor, expected the ids and types {original!r}"
    )
    assert second["table-uuid"] == first["table-uuid"], (
        "the successor metadata names a different table-uuid than the first"
    )
    logged = [e["metadata-file"] for e in second.get("metadata-log", [])]
    assert first_loc in logged, f"successor metadata-log {logged!r} does not name the first file"

    reread = _read_json(s3, first_loc)
    assert reread == first, "the first metadata file changed in S3 after the schema update"
    assert _field_names(reread, reread["current-schema-id"]) == ["order_id", "status"], (
        "the first metadata file no longer reads as the original two-column schema"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
