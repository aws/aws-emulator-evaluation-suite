"""import-tab-delimited-csv-with-header-list-keeps-first-line-and-strings."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-tab-delimited-csv-with-header-list-keeps-first-line-and-strings"
GROUP = "import-csv-options"
SERVICES = ["dynamodb", "s3"]

_HEADERS = ["sku", "colour", "qty"]
# No header line: with HeaderList given, the first line is a data row. A comma inside a value
# stays in the value because the tab is the delimiter.
_ROWS = [("7", "red", "3"), ("12", "navy, dark", "040"), ("31", "green", "-5")]
_TERMINAL = ("COMPLETED", "FAILED", "CANCELLED")


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 45.0))


def _import_settled(ddb, arn: str, wait_s: float) -> dict:
    """Poll DescribeImport until the job leaves IN_PROGRESS/CANCELLING."""
    stop = time.monotonic() + wait_s
    while True:
        desc = ddb.describe_import(ImportArn=arn)["ImportTableDescription"]
        if desc["ImportStatus"] in _TERMINAL:
            return desc
        if time.monotonic() > stop:
            raise AssertionError(f"import still {desc['ImportStatus']!r} after {wait_s:.0f}s")
        time.sleep(2)


def _remove_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _remove_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A tab-delimited CSV imported with a HeaderList loads its first line as an item, splits on tabs
    only, types the key by its definition and stores every other column as a string.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/S3DataImport.Format.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-tsvimp-")
    table = ctx.unique_name("sim2real-xsvc-tsvimp-")
    prefix = "stock/"

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    body = "".join("\t".join(row) + "\n" for row in _ROWS)
    s3.put_object(Bucket=bucket, Key=f"{prefix}part-0.tsv", Body=body.encode("utf-8"))

    started = ddb.import_table(
        S3BucketSource={"S3Bucket": bucket, "S3KeyPrefix": prefix},
        InputFormat="CSV",
        InputFormatOptions={"Csv": {"Delimiter": "\t", "HeaderList": _HEADERS}},
        TableCreationParameters={
            "TableName": table,
            "AttributeDefinitions": [{"AttributeName": "sku", "AttributeType": "N"}],
            "KeySchema": [{"AttributeName": "sku", "KeyType": "HASH"}],
            "BillingMode": "PAY_PER_REQUEST",
        },
    )["ImportTableDescription"]
    import_arn = started["ImportArn"]
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    # The table and bucket stay until the job has stopped reading and writing.
    ctx.on_cleanup(lambda: _import_settled(ddb, import_arn, _budget(ctx, 900)))

    done = _import_settled(ddb, import_arn, _budget(ctx, 1200))
    counts = (done["ImportStatus"], done.get("ProcessedItemCount"), done.get("ImportedItemCount"),
              done.get("ErrorCount"))
    assert counts == ("COMPLETED", len(_ROWS), len(_ROWS), 0), (
        f"import ended (status, processed, imported, errors) = {counts!r}, "
        f"failure {done.get('FailureCode')!r}; expected COMPLETED with {len(_ROWS)} items, no errors"
    )
    opts = done.get("InputFormatOptions", {}).get("Csv", {})
    assert (opts.get("Delimiter"), opts.get("HeaderList")) == ("\t", _HEADERS), (
        f"DescribeImport reports CSV options {opts!r}"
    )

    items = []
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        items.extend(page["Items"])
    expected = [
        {"sku": {"N": sku}, "colour": {"S": colour}, "qty": {"S": qty}}
        for sku, colour, qty in _ROWS
    ]
    got = sorted(items, key=lambda i: int(i["sku"]["N"]))
    assert got == expected, f"the imported table holds {got!r}, expected exactly {expected!r}"

    first = ddb.get_item(TableName=table, Key={"sku": {"N": _ROWS[0][0]}}, ConsistentRead=True)
    assert first.get("Item") == expected[0], (
        f"GetItem of the file's first line returned {first.get('Item')!r}, expected {expected[0]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
