"""put-rows-commits-a-snapshot-holding-the-accepted-rows."""
from __future__ import annotations

import io
import json
import struct
import time
import zlib
from urllib.parse import urlparse

import pyarrow.parquet as pq
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rows-commits-a-snapshot-holding-the-accepted-rows"
GROUP = "streaming-ingest"
SERVICES = ["s3tables"]

_SCHEMA = {
    "fields": [
        {"name": "reading_id", "type": "long", "required": True},
        {"name": "sensor", "type": "string", "required": False},
        {"name": "celsius", "type": "double", "required": False},
    ]
}
_ROWS = [
    {"reading_id": 101, "sensor": "north-wall", "celsius": 18.5},
    {"reading_id": 102, "sensor": "south-wall", "celsius": 21.25},
    {"reading_id": 103, "sensor": "roof", "celsius": 9.0},
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(30.0, min(cap_s, left - 45.0))


def _get_bytes(s3, location: str) -> bytes:
    parsed = urlparse(location)
    assert parsed.scheme == "s3" and parsed.netloc and parsed.path, (
        f"table file location {location!r} is not an s3://bucket/key URI"
    )
    return s3.get_object(Bucket=parsed.netloc, Key=parsed.path.lstrip("/"))["Body"].read()


def _read_metadata(s3, location: str) -> dict:
    return json.loads(_get_bytes(s3, location))


def _named_types(schema, found: dict) -> dict:
    """Every named record, enum and fixed type a schema defines, keyed by name."""
    if isinstance(schema, list):
        for branch in schema:
            _named_types(branch, found)
    elif isinstance(schema, dict):
        if schema.get("type") in ("record", "enum", "fixed"):
            found[schema["name"]] = schema
        for field in schema.get("fields", []):
            _named_types(field["type"], found)
        for key in ("items", "values"):
            _named_types(schema.get(key), found)
        if isinstance(schema.get("type"), (dict, list)):
            _named_types(schema["type"], found)
    return found


class _AvroReader:
    """Decodes Avro binary values against a parsed schema (records, unions, arrays, maps)."""

    def __init__(self, data: bytes):
        self.buf, self.pos, self.named = data, 0, {}

    def take(self, n: int) -> bytes:
        out = self.buf[self.pos:self.pos + n]
        assert len(out) == n, "the Avro data ends inside a value"
        self.pos += n
        return out

    def long(self) -> int:
        shift = result = 0
        while True:
            byte = self.take(1)[0]
            result |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                return (result >> 1) ^ -(result & 1)

    def blocks(self):
        while (count := self.long()) != 0:
            if count < 0:
                count = -count
                self.long()
            yield from range(count)

    def value(self, schema):
        if isinstance(schema, list):
            return self.value(schema[self.long()])
        kind = schema["type"] if isinstance(schema, dict) else schema
        if isinstance(kind, (dict, list)):
            return self.value(kind)
        if kind in self.named:
            return self.value(self.named[kind])
        if kind == "null":
            return None
        if kind == "boolean":
            return self.take(1) != b"\x00"
        if kind in ("int", "long"):
            return self.long()
        if kind == "float":
            return struct.unpack("<f", self.take(4))[0]
        if kind == "double":
            return struct.unpack("<d", self.take(8))[0]
        if kind == "bytes":
            return self.take(self.long())
        if kind == "string":
            return self.take(self.long()).decode()
        if kind == "fixed":
            return self.take(schema["size"])
        if kind == "enum":
            return schema["symbols"][self.long()]
        if kind == "array":
            return [self.value(schema["items"]) for _ in self.blocks()]
        if kind == "map":
            return {self.value("string"): self.value(schema["values"]) for _ in self.blocks()}
        if kind == "record":
            return {f["name"]: self.value(f["type"]) for f in schema["fields"]}
        raise AssertionError(f"unsupported Avro type {kind!r}")


def _inflate(codec: str, block: bytes) -> bytes:
    if codec == "deflate":
        return zlib.decompress(block, -15)
    if codec == "null":
        return block
    raise AssertionError(f"unsupported Avro codec {codec!r}")


def _avro_records(data: bytes) -> list[dict]:
    """Every record in an Avro object container file (null or deflate codec)."""
    head = _AvroReader(data)
    assert head.take(4) == b"Obj\x01", "the manifest file is not an Avro object container"
    meta = head.value({"type": "map", "values": "bytes"})
    schema = json.loads(meta["avro.schema"])
    named = _named_types(schema, {})
    codec = meta.get("avro.codec", b"null").decode()
    sync = head.take(16)
    records = []
    while head.pos < len(head.buf):
        count = head.long()
        block = head.take(head.long())
        assert head.take(16) == sync, "an Avro block is not followed by the file's sync marker"
        body = _AvroReader(_inflate(codec, block))
        body.named = named
        records.extend(body.value(schema) for _ in range(count))
    return records


def _current_snapshot(meta: dict) -> dict | None:
    current = meta.get("current-snapshot-id")
    for snap in meta.get("snapshots") or []:
        if snap.get("snapshot-id") == current:
            return snap
    return None


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Rows written with PutRows are counted in acceptedRows and committed to the table: its
    metadata advances to an append snapshot whose live data files hold exactly the rows written.
    """
    s3t = ctx.client("s3tables")
    s3 = ctx.client("s3")
    bucket_name = ctx.unique_name("sim2real-behav-rows-")
    namespace = "readings"
    table = "sensor_readings"

    bucket_arn = s3t.create_table_bucket(name=bucket_name)["arn"]
    ctx.on_cleanup(_teardown(lambda: s3t.delete_table_bucket(tableBucketARN=bucket_arn),
                             "NotFoundException"))
    s3t.create_namespace(tableBucketARN=bucket_arn, namespace=[namespace])
    ctx.on_cleanup(_teardown(
        lambda: s3t.delete_namespace(tableBucketARN=bucket_arn, namespace=namespace),
        "NotFoundException"))
    created = s3t.create_table(
        tableBucketARN=bucket_arn, namespace=namespace, name=table, format="ICEBERG",
        metadata={"iceberg": {"schema": _SCHEMA}},
    )
    ctx.on_cleanup(_teardown(
        lambda: s3t.delete_table(tableBucketARN=bucket_arn, namespace=namespace, name=table),
        "NotFoundException"))
    table_arn = created["tableARN"]

    initial = s3t.get_table_metadata_location(
        tableBucketARN=bucket_arn, namespace=namespace, name=table)["metadataLocation"]
    initial_meta = _read_metadata(s3, initial)
    assert _current_snapshot(initial_meta) is None, (
        f"a table created with only a schema already has a current snapshot: "
        f"{initial_meta.get('current-snapshot-id')!r}"
    )

    payload = "".join(json.dumps(r) + "\n" for r in _ROWS).encode()
    put = s3t.put_rows(tableARN=table_arn, payloadFormat="JSON", payload=payload)
    assert put["acceptedRows"] == len(_ROWS), (
        f"PutRows accepted {put['acceptedRows']!r} rows of the {len(_ROWS)} it was sent"
    )

    # The channel buffers rows and commits them on its own; poll the metadata pointer.
    deadline = time.monotonic() + _wait_budget(ctx, 240.0)
    location, snapshot = initial, None
    while True:
        location = s3t.get_table_metadata_location(
            tableBucketARN=bucket_arn, namespace=namespace, name=table)["metadataLocation"]
        if location != initial:
            snapshot = _current_snapshot(_read_metadata(s3, location))
            if snapshot and snapshot.get("summary", {}).get("total-records") == str(len(_ROWS)):
                break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no committed snapshot holding {len(_ROWS)} records appeared; last location "
                f"changed={location != initial!r}, last snapshot summary "
                f"{(snapshot or {}).get('summary')!r}"
            )
        time.sleep(2)

    meta = _read_metadata(s3, location)
    assert meta["current-schema-id"] == initial_meta["current-schema-id"], (
        f"committing rows changed the current schema id from "
        f"{initial_meta['current-schema-id']!r} to {meta['current-schema-id']!r}"
    )
    summary = snapshot["summary"]
    assert summary.get("operation") == "append", (
        f"the commit's snapshot operation is {summary.get('operation')!r}, expected 'append'"
    )
    assert location.startswith(initial.rsplit("/", 1)[0] + "/"), (
        f"the new metadata file {location!r} is not beside the table's first one {initial!r}"
    )

    # Walk the snapshot's manifest list to its live data files and read the rows back.
    data_paths = []
    for listed in _avro_records(_get_bytes(s3, snapshot["manifest-list"])):
        for entry in _avro_records(_get_bytes(s3, listed["manifest_path"])):
            data_file = entry["data_file"]
            if entry["status"] != 2 and data_file.get("content", 0) == 0:
                data_paths.append(data_file["file_path"])
    assert len(data_paths) == int(summary.get("total-data-files", "-1")), (
        f"the snapshot's manifests list {len(data_paths)} live data file(s) but its summary "
        f"counts {summary.get('total-data-files')!r}"
    )
    stored = []
    for path in data_paths:
        stored.extend(pq.read_table(io.BytesIO(_get_bytes(s3, path))).to_pylist())
    columns = [f["name"] for f in _SCHEMA["fields"]]
    got = sorted(({c: r.get(c) for c in columns} for r in stored), key=lambda r: r["reading_id"])
    assert got == _ROWS, f"the committed data files hold rows {got!r}, expected {_ROWS!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
