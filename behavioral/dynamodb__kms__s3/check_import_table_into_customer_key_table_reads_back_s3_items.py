"""import-table-into-customer-key-table-reads-back-s3-items."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-table-into-customer-key-table-reads-back-s3-items"
GROUP = "import-encryption"
SERVICES = ["dynamodb", "kms", "s3"]

_ROWS = {"sku-101": "anchor", "sku-202": "lantern", "sku-303": "compass"}


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _wait_s(ctx, cap: float) -> float:
    """A wait bound under the check's remaining budget, never below a short floor."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30.0))


def _poll(ctx, read, done, cap: float, what: str):
    """Read until ``done(value)`` holds; raise naming the last value when the bound runs out."""
    deadline = time.monotonic() + _wait_s(ctx, cap)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read was {value!r}")
        time.sleep(2)


def _gone_ok(undo, *gone: str):
    """Teardown that returns only when the resource reports one of its own not-found codes."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _remove_table(ctx, ddb, name: str) -> None:
    """Delete the imported table once it can be deleted, and wait until it is gone."""
    deadline = time.monotonic() + _wait_s(ctx, 300.0)
    for attempt in range(10):
        try:
            ddb.delete_table(TableName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 15))
    attempts = max(3, int(_wait_s(ctx, 300.0) / 2))
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": attempts}
    )


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _creation(table: str, sse: dict) -> dict:
    return {
        "TableName": table,
        "AttributeDefinitions": [{"AttributeName": "sku", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "sku", "KeyType": "HASH"}],
        "BillingMode": "PAY_PER_REQUEST",
        "SSESpecification": sse,
    }


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ImportTable from S3 into a new table under a customer managed key serves every S3 item from a
    table encrypted with that key, and DynamoDB holds a grant on the key for the imported table.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/S3DataImport.Requesting.html
    """
    _FAILED_TEARDOWNS.clear()
    ddb = ctx.client("dynamodb")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    stem = ctx.unique_name("sim2real-xsvc-impcmk-")

    key = kms.create_key(
        Description="sim2real imported table key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    _on_cleanup(ctx, lambda: _schedule_key_deletion(kms, KeyId=key["KeyId"], PendingWindowInDays=7))

    bucket = stem
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    _on_cleanup(ctx, _gone_ok(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    lines = [json.dumps({"Item": {"sku": {"S": sku}, "label": {"S": label}}})
             for sku, label in _ROWS.items()]
    s3.put_object(Bucket=bucket, Key="rows/part-0.json", Body="\n".join(lines).encode())

    table = f"{stem}-tbl"
    _on_cleanup(ctx, lambda: _remove_table(ctx, ddb, table))
    started = ddb.import_table(
        S3BucketSource={"S3Bucket": bucket, "S3KeyPrefix": "rows/"},
        InputFormat="DYNAMODB_JSON",
        InputCompressionType="NONE",
        TableCreationParameters=_creation(
            table, {"Enabled": True, "SSEType": "KMS", "KMSMasterKeyId": key["Arn"]}
        ),
    )["ImportTableDescription"]
    done = _poll(
        ctx, lambda: ddb.describe_import(ImportArn=started["ImportArn"])["ImportTableDescription"],
        lambda d: d["ImportStatus"] in ("COMPLETED", "FAILED", "CANCELLED"), 900.0,
        "the import never reached a terminal status",
    )
    assert (done["ImportStatus"], done.get("ImportedItemCount"), done.get("ErrorCount")) == (
        "COMPLETED", len(_ROWS), 0
    ), (
        f"the import ended {done['ImportStatus']!r} with {done.get('ImportedItemCount')!r} "
        f"imported and {done.get('ErrorCount')!r} errors; expected COMPLETED, {len(_ROWS)}, 0"
    )

    active = _poll(ctx, lambda: ddb.describe_table(TableName=table)["Table"],
                   lambda t: t["TableStatus"] == "ACTIVE", 240.0,
                   "the imported table never became ACTIVE")
    ddb.tag_resource(ResourceArn=active["TableArn"], Tags=[{"Key": "sim2real", "Value": CHECK}])
    sse = active.get("SSEDescription", {})
    assert (sse.get("Status"), sse.get("SSEType"), sse.get("KMSMasterKeyArn")) == (
        "ENABLED", "KMS", key["Arn"]
    ), f"the imported table reports SSE {sse!r}; expected ENABLED KMS under the customer key"

    for sku, label in _ROWS.items():
        got = ddb.get_item(TableName=table, Key={"sku": {"S": sku}}, ConsistentRead=True)
        assert got.get("Item") == {"sku": {"S": sku}, "label": {"S": label}}, (
            f"the imported table returned {got.get('Item')!r} for {sku!r}; expected label {label!r}"
        )

    def _table_grants() -> list:
        return [
            g for g in kms.list_grants(KeyId=key["KeyId"])["Grants"]
            if g.get("Constraints", {}).get("EncryptionContextSubset", {})
            .get("aws:dynamodb:tableName") == table
        ]

    _poll(ctx, _table_grants, bool, 60.0,
          "the customer key holds no grant constrained to the imported table")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
