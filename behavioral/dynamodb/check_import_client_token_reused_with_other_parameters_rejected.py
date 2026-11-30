"""import-client-token-reused-with-other-parameters-rejected."""

from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-client-token-reused-with-other-parameters-rejected"
GROUP = "import-from-s3"
SERVICES = ["dynamodb"]

_FINAL = ("COMPLETED", "FAILED", "CANCELLED")
_MISMATCH = (
    "ImportConflictException",
    "Import conflict: Duplicate request detected with conflicting parameters",
)


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check, quoting it."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _seed_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-ddbtok-").lower()
    req = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket refuses a LocationConstraint
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(_teardown(lambda: _wipe(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    row = {"Item": {"sku": {"S": "sku-1"}, "stock": {"N": "9"}}}
    s3.put_object(Bucket=name, Key="feed/items.json", Body=json.dumps(row).encode("utf-8"))
    return name


def _wipe(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        gone = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if gone:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": gone})
    s3.delete_bucket(Bucket=bucket)


def _request(bucket: str, table: str, token: str) -> dict:
    return {
        "ClientToken": token,
        "S3BucketSource": {"S3Bucket": bucket, "S3KeyPrefix": "feed/"},
        "InputFormat": "DYNAMODB_JSON",
        "TableCreationParameters": {
            "TableName": table,
            "AttributeDefinitions": [{"AttributeName": "sku", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "sku", "KeyType": "HASH"}],
            "BillingMode": "PAY_PER_REQUEST",
        },
    }


def _until_final(ddb, arn: str, budget_s: float) -> dict:
    """DescribeImport until a terminal status, pausing longer each round."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        desc = ddb.describe_import(ImportArn=arn)["ImportTableDescription"]
        if desc["ImportStatus"] in _FINAL:
            return desc
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"import still {desc['ImportStatus']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _retire(ddb, arn: str, table: str) -> None:
    _until_final(ddb, arn, 240.0)
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ImportTable replays an identical request carrying a used ClientToken as the same import, but
    refuses that token with any other parameter changed and starts nothing for the changed request.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_ImportTable.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = _seed_bucket(ctx, s3)
    first = ctx.unique_name("sim2real-ddbtok-")
    other = ctx.unique_name("sim2real-ddbtok-")
    token = str(uuid.uuid4())

    started = ddb.import_table(**_request(bucket, first, token))["ImportTableDescription"]
    arn = started["ImportArn"]
    ctx.on_cleanup(lambda a=arn, t=first: _retire(ddb, a, t))

    replay = ddb.import_table(**_request(bucket, first, token))["ImportTableDescription"]
    assert replay["ImportArn"] == arn, "an identical request with the same token started a new import"
    assert replay["ClientToken"] == token, f"the replay reported token {replay.get('ClientToken')!r}"

    got = _refusal(lambda: ddb.import_table(**_request(bucket, other, token)))
    assert got == _MISMATCH, f"reusing the token for another table answered {got!r}"

    code, message = _refusal(lambda: ddb.describe_table(TableName=other))
    assert code == "ResourceNotFoundException", f"the refused request's table read answered {code!r}"
    assert other in message, f"the not-found message does not name the table: {message!r}"

    done = _until_final(ddb, arn, max(60.0, (ctx.time_left() or 900.0) - 240.0))
    assert (done["ImportStatus"], done["ImportedItemCount"]) == ("COMPLETED", 1), (
        f"the original import ended as {done['ImportStatus']!r} with "
        f"{done.get('ImportedItemCount')!r} item(s)"
    )
    tables = {done["TableArn"].rsplit("/", 1)[-1]}
    assert tables == {first}, f"the token's import wrote table(s) {tables!r}"

    fresh = ddb.import_table(**_request(bucket, other, str(uuid.uuid4())))["ImportTableDescription"]
    fresh_arn = fresh["ImportArn"]
    ctx.on_cleanup(lambda a=fresh_arn, t=other: _retire(ddb, a, t))
    assert fresh_arn != arn, "a fresh token for the other table returned the first import"
    later = _until_final(ddb, fresh_arn, max(60.0, (ctx.time_left() or 600.0) - 120.0))
    assert later["ImportStatus"] == "COMPLETED", f"the fresh-token import ended {later['ImportStatus']!r}"
    item = ddb.get_item(TableName=other, Key={"sku": {"S": "sku-1"}}, ConsistentRead=True)
    assert item.get("Item", {}).get("stock") == {"N": "9"}, f"the fresh import's table holds {item!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
