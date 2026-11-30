"""import-with-undefined-sort-key-attribute-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-with-undefined-sort-key-attribute-rejected"
GROUP = "import"
SERVICES = ["dynamodb", "logs", "s3"]

IMPORT_LOGS = "/aws-dynamodb/imports"
TAG = [{"Key": "sim2real", "Value": "import-undefined-sort-key"}]
KEYS = [{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}]


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, shortened to the runner's remaining time less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 15.0))


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _remove_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _log_events(logs, import_id: str) -> list:
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=IMPORT_LOGS, logStreamNamePrefix=import_id)
        return [e["message"] for p in pages for e in p["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _imports_into(ddb, table_arn: str) -> list:
    out, token = [], None
    while True:
        page = ddb.list_imports(TableArn=table_arn, **({"NextToken": token} if token else {}))
        out.extend(page.get("ImportSummaryList", []))
        token = page.get("NextToken")
        if not token:
            return out


def _settle_and_drop(ddb, logs, table: str, import_arn: str):
    """A cleanup that waits for the import to end, then deletes its table and log streams."""

    def run_cleanup() -> None:
        deadline = time.monotonic() + 900
        while ddb.describe_import(ImportArn=import_arn)["ImportTableDescription"][
                "ImportStatus"] in ("IN_PROGRESS", "CANCELLING"):
            if time.monotonic() > deadline:
                raise AssertionError("the import had not ended 900 s into cleanup")
            time.sleep(2)
        try:
            while ddb.describe_table(TableName=table)["Table"]["TableStatus"] == "CREATING":
                if time.monotonic() > deadline:
                    raise AssertionError("the imported table was still CREATING in cleanup")
                time.sleep(2)
            ddb.delete_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
        prefix = import_arn.rsplit("/", 1)[-1]
        try:
            streams = logs.describe_log_streams(
                logGroupName=IMPORT_LOGS, logStreamNamePrefix=prefix)["logStreams"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            streams = []
        for st in streams:
            try:
                logs.delete_log_stream(logGroupName=IMPORT_LOGS, logStreamName=st["logStreamName"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise

    return run_cleanup


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ImportTable whose key schema names a sort key missing from AttributeDefinitions is refused,
    leaving no table and no import: the request with the attribute defined then creates the table
    and is the only import ListImports names for it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/S3DataImport.Validation.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-xsvc-impkey-")

    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=name, **where)
    ctx.on_cleanup(lambda: _remove_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": TAG})
    rows = [{"Item": {"pk": {"S": "p"}, "sk": {"S": s}}} for s in ("one", "two")]
    s3.put_object(Bucket=name, Key="data/part.json",
                  Body=b"".join(json.dumps(r).encode() + b"\n" for r in rows))
    table_arn = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{name}"

    def start(defs: list):
        return ddb.import_table(
            S3BucketSource={"S3Bucket": name, "S3KeyPrefix": "data/"},
            InputFormat="DYNAMODB_JSON",
            TableCreationParameters={"TableName": name, "BillingMode": "PAY_PER_REQUEST",
                                     "AttributeDefinitions": defs, "KeySchema": KEYS})

    code, msg = _refusal(lambda: start([{"AttributeName": "pk", "AttributeType": "S"}]))
    want = "Invalid KeySchema: Some index key attribute have no definition"
    assert (code, msg) == ("ValidationException", want), (
        f"ImportTable with an undefined sort key gave {(code, msg)!r}, expected "
        f"ValidationException with {want!r}")
    code, _ = _refusal(lambda: ddb.describe_table(TableName=name))
    assert code == "ResourceNotFoundException", (
        f"after the refused import DescribeTable gave {code!r}, expected ResourceNotFoundException")
    assert _imports_into(ddb, table_arn) == [], (
        f"ListImports for the refused table lists {_imports_into(ddb, table_arn)!r}")

    # Re-read just before the legal neighbour, which itself is refused if the table name is taken.
    code, _ = _refusal(lambda: ddb.describe_table(TableName=name))
    assert code == "ResourceNotFoundException", (
        f"before the corrected import DescribeTable gave {code!r}, expected ResourceNotFoundException")
    before = _imports_into(ddb, table_arn)
    assert before == [], f"before the corrected import ListImports lists {len(before)} import(s)"
    accepted = start([{"AttributeName": "pk", "AttributeType": "S"},
                      {"AttributeName": "sk", "AttributeType": "S"}])["ImportTableDescription"]
    import_arn = accepted["ImportArn"]
    ctx.on_cleanup(_settle_and_drop(ddb, logs, name, import_arn))
    assert re.fullmatch(re.escape(f"{table_arn}/import/") + r"[0-9A-Za-z-]+", import_arn), (
        f"ImportArn is not shaped <table arn>/import/<id>: {import_arn!r}")

    deadline = time.monotonic() + _budget_s(ctx, 1500.0)
    while True:
        desc = ddb.describe_import(ImportArn=import_arn)["ImportTableDescription"]
        if desc["ImportStatus"] not in ("IN_PROGRESS", "CANCELLING"):
            break
        assert time.monotonic() < deadline, "the corrected import was still IN_PROGRESS"
        time.sleep(2)
    assert desc["ImportStatus"] == "COMPLETED", (
        f"the corrected import ended {desc['ImportStatus']!r} ({desc.get('FailureCode')!r})")
    sks = sorted(i["sk"]["S"] for i in ddb.query(
        TableName=name, KeyConditionExpression="pk = :p",
        ExpressionAttributeValues={":p": {"S": "p"}}, ConsistentRead=True)["Items"])
    assert sks == ["one", "two"], f"the corrected import's table holds sort keys {sks!r}"
    listed = [i["ImportArn"] for i in _imports_into(ddb, table_arn)]
    assert listed == [import_arn], f"ListImports for the table lists {len(listed)} import(s)"

    start_line = f"Starting to import data for {import_arn}"
    log_deadline = time.monotonic() + _budget_s(ctx, 300.0)
    events = _log_events(logs, import_arn.rsplit("/", 1)[-1])
    while start_line not in events:
        assert time.monotonic() < log_deadline, (
            f"the accepted import's start event never reached {IMPORT_LOGS}: {events!r}")
        time.sleep(2)
        events = _log_events(logs, import_arn.rsplit("/", 1)[-1])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
