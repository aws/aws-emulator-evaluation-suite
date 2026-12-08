"""bulk-put-items-reaches-completed-and-completed-with-errors."""
from __future__ import annotations

import gzip
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-reaches-completed-and-completed-with-errors"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_TERMINAL = ("COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED")
_ARN_SHAPE = "arn:aws:dynamodb:{region}:{account}:bulk-operation/"


def _guarded(undo, *gone: str):
    """Cleanup that re-raises any failure except the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _line(pk: str, n: int | None) -> str:
    item = {"pk": {"S": pk}} if pk else {}
    if n is not None:
        item["qty"] = {"N": str(n)}
    return json.dumps({"Item": item})


def _empty_bucket(s3, bucket: str) -> None:
    """Delete every object, then the bucket; a report written late is retried a few times."""
    for attempt in range(6):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _drop_table(ddb, name: str) -> None:
    _guarded(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException")()
    ddb.get_waiter("table_not_exists").wait(TableName=name,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 120})


def _settle(ddb, arn: str) -> None:
    """Cancel an operation that is still running and wait until it is terminal."""
    status = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"][
        "BulkOperationStatus"]
    if status in _TERMINAL:
        return
    _guarded(lambda: ddb.cancel_bulk_operation(BulkOperationArn=arn),
             "ResourceNotFoundException", "ValidationException")()
    for _ in range(90):
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _TERMINAL:
            return
        time.sleep(2)
    raise AssertionError(f"the bulk operation stayed {desc['BulkOperationStatus']!r} after cancel")


def _report(s3, bucket: str, prefix: str) -> tuple:
    """(manifest keys, manifest rows, error records, error-file keys) written under ``prefix``."""
    keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix) for o in page.get("Contents", [])]
    manifest_keys = [k for k in keys if k.endswith("/manifest-files.json")]
    error_keys = [k for k in keys if "/output/errors/" in k]
    manifest = [json.loads(line) for k in manifest_keys for line in
                s3.get_object(Bucket=bucket, Key=k)["Body"].read().decode().splitlines() if line]
    records = [json.loads(line) for k in error_keys for line in gzip.decompress(
        s3.get_object(Bucket=bucket, Key=k)["Body"].read()).decode().splitlines() if line]
    return manifest_keys, manifest, records, error_keys


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A bulk put of only valid items ends COMPLETED with every item written, and one holding an
    item without its key ends COMPLETED_WITH_ERRORS, counting it failed and writing the rest.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Requesting.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ddb-bulkwait-")
    clean_table = ctx.unique_name("sim2real-ddb-bulkok-")
    mixed_table = ctx.unique_name("sim2real-ddb-bulkerr-")

    placement = {}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _empty_bucket(s3, bucket))

    clean_rows = {"alpha": 3, "bravo": 5, "charlie": 8}
    mixed_rows = {"delta": 13, "echo": 21}
    s3.put_object(Bucket=bucket, Key="in-clean/part-0.json",
                  Body="\n".join(_line(k, v) for k, v in clean_rows.items()).encode() + b"\n")
    s3.put_object(Bucket=bucket, Key="in-mixed/part-0.json",
                  Body="\n".join([_line("delta", 13), _line("", 34), _line("echo", 21)]).encode()
                  + b"\n")

    for name in (clean_table, mixed_table):
        ddb.create_table(TableName=name, KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
                         AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                         BillingMode="PAY_PER_REQUEST",
                         Tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(lambda n=name: _drop_table(ddb, n))
    for name in (clean_table, mixed_table):
        ddb.get_waiter("table_exists").wait(TableName=name,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    prefix = _ARN_SHAPE.format(region=ctx.region, account=ctx.account)
    started = {}
    for name, source in ((clean_table, "in-clean/"), (mixed_table, "in-mixed/")):
        desc = ddb.start_bulk_put_items(
            ClientToken=str(uuid.uuid4()),
            TableName=name,
            InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": source,
                                  "InputFormat": "DYNAMODB_JSON", "InputCompressionType": "NONE"},
            OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": f"report-{source}",
                                   "OutputType": ["ERROR"]},
        )["BulkOperationDescription"]
        arn = desc["BulkOperationArn"]
        ctx.on_cleanup(lambda a=arn: _settle(ddb, a))
        assert arn.startswith(prefix) and len(arn) > len(prefix), (
            f"the start returned a handle that is not a bulk-operation ARN: {arn!r}")
        started[name] = arn

    deadline = time.monotonic() + max(60.0, ctx.time_left() - 120.0)
    final = {}
    while len(final) < len(started):
        for name, arn in started.items():
            if name in final:
                continue
            desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
            if desc["BulkOperationStatus"] in _TERMINAL:
                final[name] = desc
        if len(final) < len(started):
            if time.monotonic() > deadline:
                raise AssertionError(f"bulk operations not terminal in time; done: {sorted(final)!r}")
            time.sleep(2)

    clean = final[clean_table]
    assert (clean["BulkOperationStatus"], clean.get("FailedItemCount")) == ("COMPLETED", 0), (
        f"the all-valid operation ended {clean['BulkOperationStatus']!r} with "
        f"{clean.get('FailedItemCount')!r} failed items, {clean.get('FailureCode')!r}")
    assert clean.get("ProcessedItemCount") == len(clean_rows), (
        f"the all-valid operation processed {clean.get('ProcessedItemCount')!r} records")

    mixed = final[mixed_table]
    assert (mixed["BulkOperationStatus"], mixed.get("FailedItemCount")) == (
        "COMPLETED_WITH_ERRORS", 1), (
        f"the operation with one keyless item ended {mixed['BulkOperationStatus']!r} with "
        f"{mixed.get('FailedItemCount')!r} failed items, {mixed.get('FailureCode')!r}")
    assert mixed.get("ProcessedItemCount") == len(mixed_rows) + 1, (
        f"the mixed operation processed {mixed.get('ProcessedItemCount')!r} records")

    # The ERROR report: the mixed run's names the keyless record by its source object and index;
    # the all-valid run, whose manifest shows its output was written, has no error file.
    reports = {}
    for name, source in ((clean_table, "in-clean/"), (mixed_table, "in-mixed/")):
        op_id = started[name].rsplit("/", 1)[1]
        reports[name] = _report(s3, bucket, f"report-{source}")
        manifest_keys, manifest, _, _ = reports[name]
        assert len(manifest_keys) == 1 and (
            f"/AWSDynamoDB/BulkOperation/{ctx.account}:{op_id}" in manifest_keys[0]), (
            f"the {source} run wrote manifests {manifest_keys!r}")
        source_arn = f"arn:aws:s3:::{bucket}/{source}part-0.json"
        assert [(m.get("inputSourceArn"), m.get("fileProcessingStatus")) for m in manifest] == [
            (source_arn, "FULLY_PROCESSED")], f"the {source} manifest reads {manifest!r}"
    clean_errors = reports[clean_table][3]
    assert clean_errors == [], f"the all-valid run wrote error files {clean_errors!r}"
    records = reports[mixed_table][2]
    located = [r.get("itemLocation") for r in records]
    assert located == [{"inputSourceArn": f"arn:aws:s3:::{bucket}/in-mixed/part-0.json",
                        "itemIndex": 1}], f"the mixed run's error report locates {located!r}"
    reasons = records[0].get("errorMessages")
    assert isinstance(reasons, list) and reasons and all(
        isinstance(r, str) and r for r in reasons), (
        f"the error record for the keyless item gives reasons {reasons!r}")

    for name, rows in ((clean_table, clean_rows), (mixed_table, mixed_rows)):
        scanned = ddb.scan(TableName=name, ConsistentRead=True)["Items"]
        got = {i["pk"]["S"]: int(i["qty"]["N"]) for i in scanned}
        assert got == rows, f"table written by the bulk put holds {got!r}, expected {rows!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
