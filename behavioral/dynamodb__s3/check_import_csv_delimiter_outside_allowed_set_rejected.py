"""import-csv-delimiter-outside-allowed-set-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-csv-delimiter-outside-allowed-set-rejected"
GROUP = "import-csv-options"
SERVICES = ["dynamodb", "s3"]

_TERMINAL = ("COMPLETED", "FAILED", "CANCELLED")


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 45.0))


def _import_settled(ddb, arn: str, wait_s: float) -> dict:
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


def _start_import(ctx, ddb, bucket: str, prefix: str, table: str, delimiter: str) -> dict:
    """ImportTable of the prefix as CSV; an accepted job is settled and its table dropped later."""
    out = ddb.import_table(
        S3BucketSource={"S3Bucket": bucket, "S3KeyPrefix": prefix},
        InputFormat="CSV",
        InputFormatOptions={"Csv": {"Delimiter": delimiter, "HeaderList": ["code", "label"]}},
        TableCreationParameters={
            "TableName": table,
            "AttributeDefinitions": [{"AttributeName": "code", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "code", "KeyType": "HASH"}],
            "BillingMode": "PAY_PER_REQUEST",
        },
    )["ImportTableDescription"]
    arn = out["ImportArn"]
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ctx.on_cleanup(lambda: _import_settled(ddb, arn, _budget(ctx, 900)))
    return out


def _refusal(fn) -> tuple:
    """(code, message) of the refused call; an accepted call raises naming what it started."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"ImportTable accepted the request: {out.get('ImportStatus')!r}")


def _describe_missing(ddb, table: str) -> tuple:
    """(code, message) DescribeTable answers for an absent table; a table that exists raises."""
    try:
        found = ddb.describe_table(TableName=table)["Table"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message") or ""
    raise AssertionError(f"DescribeTable found the target table {found.get('TableStatus')!r}")


def _imports_into(ddb, table: str) -> list:
    """Import ARNs whose target table carries this name."""
    found, token = [], None
    while True:
        page = ddb.list_imports(**({"NextToken": token} if token else {}))
        found += [s["ImportArn"] for s in page.get("ImportSummaryList", [])
                  if s.get("TableArn", "").endswith(f":table/{table}")]
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ImportTable refuses a CSV delimiter outside the allowed set before creating any table, and the
    same request with an allowed delimiter imports the file.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_CsvOptions.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-csvdelim-")
    refused_table = ctx.unique_name("sim2real-xsvc-csvdelim-no-")
    control_table = ctx.unique_name("sim2real-xsvc-csvdelim-ok-")
    prefix = "labels/"

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=f"{prefix}rows.csv", Body=b"a1;alpha\nb2;beta\n")

    got = _refusal(lambda: _start_import(ctx, ddb, bucket, prefix, refused_table, "#"))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '#' at 'inputFormatOptions.csv.delimiter' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: [,;:|\\t ]",
    ), f"a '#' delimiter was refused with {got!r}"

    code, message = _describe_missing(ddb, refused_table)
    assert code == "ResourceNotFoundException" and refused_table in message, (
        f"after the refusal DescribeTable of the target answered {code!r}: {message!r}"
    )
    leftover = _imports_into(ddb, refused_table)
    assert leftover == [], f"the refused request left {len(leftover)} import job(s) listed"

    started = _start_import(ctx, ddb, bucket, prefix, control_table, ";")
    done = _import_settled(ddb, started["ImportArn"], _budget(ctx, 1200))
    assert (done["ImportStatus"], done.get("ImportedItemCount"), done.get("ErrorCount")) == (
        "COMPLETED", 2, 0
    ), (
        f"the ';' import ended {done['ImportStatus']!r} with {done.get('ImportedItemCount')!r} "
        f"items and {done.get('ErrorCount')!r} errors ({done.get('FailureCode')!r})"
    )
    item = ddb.get_item(TableName=control_table, Key={"code": {"S": "b2"}}, ConsistentRead=True)
    assert item.get("Item") == {"code": {"S": "b2"}, "label": {"S": "beta"}}, (
        f"the ';' import stored {item.get('Item')!r} for code b2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
