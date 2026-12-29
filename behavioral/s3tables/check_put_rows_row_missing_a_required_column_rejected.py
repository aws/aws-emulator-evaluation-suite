"""put-rows-row-missing-a-required-column-rejected."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rows-row-missing-a-required-column-rejected"
GROUP = "streaming-ingest"
SERVICES = ["s3tables"]

_COLUMNS = [
    {"name": "shipment_no", "type": "long", "required": True},
    {"name": "carrier", "type": "string", "required": False},
    {"name": "weight_kg", "type": "double", "required": False},
]
# Three rows, the last one leaving out the required column.
_MIXED = [
    {"shipment_no": 5101, "carrier": "rail", "weight_kg": 40.0},
    {"shipment_no": 5102, "carrier": "road", "weight_kg": 15.5},
    {"carrier": "sea", "weight_kg": 220.0},
]
# Rows that leave out only optional columns, in a count unlike either part of the refused batch.
_GOOD = [
    {"shipment_no": 6101, "weight_kg": 8.0},
    {"shipment_no": 6102, "carrier": "road"},
    {"shipment_no": 6103},
    {"shipment_no": 6104, "carrier": "rail", "weight_kg": 9.25},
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


def _ndjson(rows: list[dict]) -> bytes:
    return "".join(json.dumps(row) + "\n" for row in rows).encode()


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
    """PutRows refuses a batch in which one row omits a required column, and accepts rows that omit
    only optional columns: the table commits the accepted rows and none of the refused batch.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-tables-putrows.html
    """
    s3t = ctx.client("s3tables")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-rowreq-").lower()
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
        tableARN=table_arn, payloadFormat="JSON", payload=_ndjson(_MIXED)))
    assert code == "SchemaValidationException", f"the batch missing a required column was refused with {code!r}"
    bad = next(i for i, row in enumerate(_MIXED) if "shipment_no" not in row)
    expected = (f"Row at index {bad} does not match the table schema: "
                "a required column is missing or null")
    assert message == expected, f"the batch missing a required column was refused with {message!r}"

    accepted = s3t.put_rows(tableARN=table_arn, payloadFormat="JSON", payload=_ndjson(_GOOD))
    assert accepted["acceptedRows"] == len(_GOOD), (
        f"the valid batch reported acceptedRows {accepted['acceptedRows']!r}, sent {len(_GOOD)}"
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
        f"the table committed {total} rows; only the {len(_GOOD)} rows of the accepted batch "
        f"belong there, none of the {len(_MIXED)} in the refused one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
