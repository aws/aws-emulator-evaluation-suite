"""put-rows-avro-writer-field-absent-from-the-table-rejected."""
from __future__ import annotations

import hashlib
import json
import re
import struct
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rows-avro-writer-field-absent-from-the-table-rejected"
GROUP = "streaming-ingest"
SERVICES = ["s3tables"]

_COLUMNS = [
    {"name": "shipment_no", "type": "long", "required": True},
    {"name": "carrier", "type": "string", "required": False},
    {"name": "weight_kg", "type": "double", "required": False},
]
_MATCHING = [
    {"name": "shipment_no", "type": "long"},
    {"name": "carrier", "type": ["null", "string"]},
    {"name": "weight_kg", "type": ["null", "double"]},
]
# The same writer fields plus one the table has no column for.
_EXTRA = _MATCHING + [{"name": "priority", "type": "long"}]
_MIXED = [
    {"shipment_no": 9101, "carrier": "harbor", "weight_kg": 2.5, "priority": 1},
    {"shipment_no": 9102, "carrier": None, "weight_kg": 7.0, "priority": 2},
    {"shipment_no": 9103, "carrier": "air", "weight_kg": None, "priority": 3},
]
# A different row count from the refused file, so the committed total tells them apart.
_GOOD = [
    {"shipment_no": 9201, "carrier": "harbor", "weight_kg": 1.5},
    {"shipment_no": 9202, "carrier": None, "weight_kg": 3.25},
    {"shipment_no": 9203, "carrier": "inland", "weight_kg": None},
    {"shipment_no": 9204, "carrier": "coastal", "weight_kg": 11.0},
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _zigzag(n: int) -> bytes:
    """Avro's variable-length zig-zag encoding of an int or long."""
    n = (n << 1) ^ (n >> 63)
    out = bytearray()
    while n > 0x7F:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def _blob(raw: bytes) -> bytes:
    return _zigzag(len(raw)) + raw


def _datum(kind, value) -> bytes:
    if isinstance(kind, list):  # a ["null", T] union: branch index, then the branch's value
        if value is None:
            return _zigzag(kind.index("null"))
        branch = next(k for k in kind if k != "null")
        return _zigzag(kind.index(branch)) + _datum(branch, value)
    if kind == "long":
        return _zigzag(value)
    if kind == "double":
        return struct.pack("<d", value)
    if kind == "string":
        return _blob(value.encode())
    raise AssertionError(f"no encoder for Avro type {kind!r}")


def _ocf(fields: list[dict], rows: list[dict]) -> bytes:
    """One Avro object container file, null codec, holding ``rows`` in a single block."""
    schema = json.dumps({"type": "record", "name": "shipment", "fields": fields})
    sync = hashlib.sha256(schema.encode()).digest()[:16]
    header = b"Obj\x01" + _zigzag(2)
    header += _blob(b"avro.schema") + _blob(schema.encode())
    header += _blob(b"avro.codec") + _blob(b"null") + _zigzag(0) + sync
    body = b"".join(_datum(f["type"], row[f["name"]]) for row in rows for f in fields)
    return header + _zigzag(len(rows)) + _zigzag(len(body)) + body + sync


def _metadata(s3, location: str) -> dict:
    uri = urlparse(location)
    assert uri.scheme == "s3" and uri.netloc and uri.path, f"{location!r} is not an s3:// URI"
    body = s3.get_object(Bucket=uri.netloc, Key=uri.path.lstrip("/"))["Body"].read()
    return json.loads(body)


def _committed_total(meta: dict) -> int | None:
    """``total-records`` of the current snapshot, or None while the table has none."""
    current = meta.get("current-snapshot-id")
    for snap in meta.get("snapshots") or []:
        if snap.get("snapshot-id") == current:
            return int(snap.get("summary", {}).get("total-records", "0"))
    return None


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """PutRows refuses an Avro file whose writer schema has a field the table has no column for,
    accepts the same rows under a matching writer schema, and commits only the accepted file's rows.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-tables-putrows.html
    """
    s3t = ctx.client("s3tables")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-rowavro-").lower()
    namespace = "freight"
    table = "shipments"

    bucket_arn = s3t.create_table_bucket(name=bucket)["arn"]
    ctx.on_cleanup(_teardown(lambda: s3t.delete_table_bucket(tableBucketARN=bucket_arn),
                             "NotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:s3tables:{re.escape(ctx.region)}:{ctx.account}:bucket/{re.escape(bucket)}",
        bucket_arn), "the table bucket ARN does not name this Region, account and bucket"
    s3t.create_namespace(tableBucketARN=bucket_arn, namespace=[namespace])
    ctx.on_cleanup(_teardown(
        lambda: s3t.delete_namespace(tableBucketARN=bucket_arn, namespace=namespace),
        "NotFoundException"))
    table_arn = s3t.create_table(
        tableBucketARN=bucket_arn, namespace=namespace, name=table, format="ICEBERG",
        metadata={"iceberg": {"schema": {"fields": _COLUMNS}}},
    )["tableARN"]
    ctx.on_cleanup(_teardown(
        lambda: s3t.delete_table(tableBucketARN=bucket_arn, namespace=namespace, name=table),
        "NotFoundException"))
    assert re.fullmatch(
        rf"{re.escape(bucket_arn)}/table/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        table_arn), "the table ARN is not the table bucket ARN followed by /table/ and a UUID"

    first = s3t.get_table_metadata_location(
        tableBucketARN=bucket_arn, namespace=namespace, name=table)["metadataLocation"]
    assert _committed_total(_metadata(s3, first)) is None, (
        "a table created with only a schema already reports a current snapshot"
    )

    code, message = _refusal(lambda: s3t.put_rows(
        tableARN=table_arn, payloadFormat="AVRO", payload=_ocf(_EXTRA, _MIXED)))
    assert code == "BadRequestException", f"the file with an extra writer field was refused with {code!r}"
    extra = _EXTRA[-1]["name"]
    expected = (
        "The request payload is invalid: The Avro writer schema does not match the table schema. "
        f"Writer field `{extra}` does not have the name of any column in the table. Remove the "
        "writer field, or rename it to the name of a column in the table, and then retry the request."
    )
    assert message == expected, f"the file with an extra writer field was refused with {message!r}"

    accepted = s3t.put_rows(tableARN=table_arn, payloadFormat="AVRO", payload=_ocf(_MATCHING, _GOOD))
    assert accepted["acceptedRows"] == len(_GOOD), (
        f"the matching file reported acceptedRows {accepted['acceptedRows']!r}, sent {len(_GOOD)}"
    )

    # Accepted rows are buffered and committed by the service; poll the metadata pointer.
    left = ctx.time_left()
    budget_s = 300.0 if left is None else max(30.0, min(300.0, left - 60.0))
    deadline = time.monotonic() + budget_s
    total = None
    while True:
        location = s3t.get_table_metadata_location(
            tableBucketARN=bucket_arn, namespace=namespace, name=table)["metadataLocation"]
        if location != first:
            total = _committed_total(_metadata(s3, location))
            if total is not None and total >= len(_GOOD):
                break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no snapshot holding {len(_GOOD)} rows was committed in {budget_s:.0f}s; "
                f"last committed total {total!r}"
            )
        time.sleep(2)
    assert total == len(_GOOD), (
        f"the table committed {total} rows; only the {len(_GOOD)} rows of the accepted file "
        f"belong there, none of the {len(_MIXED)} in the refused file"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
