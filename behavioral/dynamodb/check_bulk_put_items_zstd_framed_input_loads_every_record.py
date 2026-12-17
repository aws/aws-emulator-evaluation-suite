"""bulk-put-items-zstd-framed-input-loads-every-record."""
from __future__ import annotations

import base64
import json
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-zstd-framed-input-loads-every-record"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_WAIT_CAP_S = 1500.0
_SRC = "zst-src/"
_OUT = "zst-out/"
_FINAL = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}
_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"

_ROWS = [
    {"sku": {"S": "zs-a"}, "qty": {"N": "7"}, "flag": {"BOOL": True}},
    {"sku": {"S": "zs-b"}, "price": {"N": "19.99"}, "labels": {"SS": ["new", "sale"]}},
    {"sku": {"S": "zs-c"}, "spec": {"M": {"w": {"N": "3"}, "tag": {"NULL": True}}},
     "raw": {"B": "3q2+7w=="}},
]
_RUN = "z" * 300
_PACKED_ROWS = [
    {"sku": {"S": "zs-d"}, "pad": {"S": _RUN}},
    {"sku": {"S": "zs-e"}, "qty": {"N": "-4"}},
    {"sku": {"S": "zs-f"}, "nums": {"NS": ["1", "2.5"]}},
]


def _zstd_frame(data: bytes) -> bytes:
    """One Zstandard frame (RFC 8878) carrying ``data`` in a single raw, last block."""
    assert len(data) < 128 * 1024, "a raw block holds at most 128 KiB"
    descriptor = 0xA0  # 4-byte content size, single segment, no checksum, no dictionary
    block_header = (len(data) << 3) | 1  # last block, block type raw
    return (_ZSTD_MAGIC + bytes([descriptor]) + struct.pack("<I", len(data))
            + block_header.to_bytes(3, "little") + data)


def _block(kind: int, size: int, payload: bytes, last: bool) -> bytes:
    """A block header (type, size, last flag) followed by its content."""
    return ((size << 3) | (kind << 1) | int(last)).to_bytes(3, "little") + payload


def _packed_frame(data: bytes, run: bytes) -> bytes:
    """A frame holding ``data`` as a compressed block (raw literals, no sequences) up to
    ``run``, an RLE block for ``run`` and a raw last block after it."""
    at = data.index(run)
    head, tail = data[:at], data[at + len(run):]
    assert len(head) < 4096 and len(set(run)) == 1, "literals fit a 12-bit size; run is one byte"
    literals = bytes([((len(head) & 0x0F) << 4) | 0b0100, len(head) >> 4]) + head + b"\x00"
    return (_ZSTD_MAGIC + bytes([0xA0]) + struct.pack("<I", len(data))
            + _block(2, len(literals), literals, False)
            + _block(1, len(run), run[:1], False)
            + _block(0, len(tail), tail, True))


def _readable(attr):
    """How a read hands back a staged value: bytes for B, sets compared without order."""
    if isinstance(attr, dict) and len(attr) == 1:
        (kind, inner), = attr.items()
        if kind == "B" and isinstance(inner, str):
            return {"B": base64.b64decode(inner)}
        if kind in ("SS", "NS"):
            return {kind: sorted(inner)}
        if kind == "M":
            return {"M": {k: _readable(v) for k, v in inner.items()}}
        return attr
    return {k: _readable(v) for k, v in attr.items()}


def _time_for(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 10.0))


def _remove_bucket(s3, bucket: str) -> None:
    """Empty and delete ``bucket``; retries with backoff if a report object lands late."""
    for attempt in range(6):
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=bucket, Key=obj["Key"])
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _remove_table(ddb, table: str) -> None:
    """Delete ``table``; a bulk operation that is still ending holds it as in use."""
    for attempt in range(8):
        try:
            ddb.delete_table(TableName=table)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))


def _describe(ddb, arn: str) -> dict:
    return ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]


def _stop(ddb, arn: str) -> None:
    """Cancel a still-running operation and wait for its final status."""
    state = _describe(ddb, arn)["BulkOperationStatus"]
    if state in _FINAL:
        return
    if state != "CANCELLING":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    deadline = time.monotonic() + 60
    while _describe(ddb, arn)["BulkOperationStatus"] not in _FINAL:
        if time.monotonic() > deadline:
            raise AssertionError("the bulk operation had not ended 60 s after the cancel")
        time.sleep(2)


def _final(ddb, arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = _describe(ddb, arn)
        if desc["BulkOperationStatus"] in _FINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s:.0f} s the operation is still {desc['BulkOperationStatus']!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A bulk put declared ZSTD decodes staged Zstandard frames, one of raw, RLE and compressed
    blocks, and writes each record they hold as an item, attribute types intact, none failed.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Requesting.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpzs-")
    table = ctx.unique_name("sim2real-bpzs-")

    extra = {}
    # us-east-1 takes no LocationConstraint; every other Region names itself.
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    lines = "".join(json.dumps({"Item": row}) + "\n" for row in _ROWS).encode()
    frame = _zstd_frame(lines)
    s3.put_object(Bucket=bucket, Key=f"{_SRC}rows.json.zst", Body=frame)
    packed_lines = "".join(json.dumps({"Item": row}) + "\n" for row in _PACKED_ROWS).encode()
    packed = _packed_frame(packed_lines, _RUN.encode())
    s3.put_object(Bucket=bucket, Key=f"{_SRC}packed.json.zst", Body=packed)
    rows = _ROWS + _PACKED_ROWS
    staged = len(frame) + len(packed)

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    arn = ddb.start_bulk_put_items(
        TableName=table,
        InputS3Configuration={
            "S3Bucket": bucket,
            "S3KeyPrefix": _SRC,
            "InputFormat": "DYNAMODB_JSON",
            "InputCompressionType": "ZSTD",
        },
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _OUT, "OutputType": ["ERROR"]},
    )["BulkOperationDescription"]["BulkOperationArn"]
    ctx.on_cleanup(lambda op=arn: _stop(ddb, op))

    end = _final(ddb, arn, _time_for(ctx, _WAIT_CAP_S))
    assert end["BulkOperationStatus"] == "COMPLETED", (
        f"the ZSTD run ended {end['BulkOperationStatus']!r}, failure "
        f"{end.get('FailureCode')!r}: {end.get('FailureMessage')!r}"
    )
    assert end["InputS3Configuration"]["InputCompressionType"] == "ZSTD", (
        f"compression reads back as {end['InputS3Configuration'].get('InputCompressionType')!r}"
    )
    assert (end["ProcessedItemCount"], end["FailedItemCount"]) == (len(rows), 0), (
        f"processed/failed {(end['ProcessedItemCount'], end['FailedItemCount'])!r}, "
        f"the two frames hold {len(rows)} valid records"
    )
    assert (end["TotalInputBytes"], end["ProcessedInputBytes"]) == (staged, staged), (
        f"total/processed input bytes {(end['TotalInputBytes'], end['ProcessedInputBytes'])!r}, "
        f"the staged frames are {staged} bytes"
    )

    for row in rows:
        key = row["sku"]
        got = ddb.get_item(TableName=table, Key={"sku": key}, ConsistentRead=True).get("Item")
        assert got is not None and _readable(got) == _readable(row), (
            f"item {key['S']!r} reads back as {got!r}, framed {row!r}"
        )
    count = ddb.scan(TableName=table, Select="COUNT", ConsistentRead=True)["Count"]
    assert count == len(rows), f"the table holds {count} items, the frames held {len(rows)}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
