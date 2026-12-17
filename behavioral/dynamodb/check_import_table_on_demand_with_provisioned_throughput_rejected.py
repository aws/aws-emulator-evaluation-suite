"""import-table-on-demand-with-provisioned-throughput-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-table-on-demand-with-provisioned-throughput-rejected"
GROUP = "import-validation"
SERVICES = ["dynamodb"]

_KEY = "batch/part-0001.json"
_RECORDS = [
    {"ticket": {"S": "t-100"}, "state": {"S": "open"}},
    {"ticket": {"S": "t-200"}, "state": {"S": "closed"}},
    {"ticket": {"S": "t-300"}, "state": {"S": "open"}},
]


def _guard(undo, *gone_codes: str):
    """Wrap ``undo`` so that only the resource's own not-found codes are swallowed."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` raises; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was accepted, expected a refusal: {out!r}")


def _remove_table(ddb, name: str) -> None:
    """Wait for the table to leave CREATING, delete it and wait until it no longer exists."""
    for _ in range(300):
        # Deletion is refused while the import still builds the table.
        if ddb.describe_table(TableName=name)["Table"]["TableStatus"] != "CREATING":
            break
        time.sleep(2)
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _remove_bucket(s3, name: str) -> None:
    s3.delete_object(Bucket=name, Key=_KEY)
    s3.delete_bucket(Bucket=name)


def _finished(ddb, ctx, arn: str) -> dict:
    """Poll DescribeImport until a terminal status, bounded by what the check has left."""
    left = ctx.time_left()
    # Keep time for teardown after the wait.
    _budget_s = 900.0 if left is None else max(30.0, left - 120.0)
    stop_at = time.monotonic() + _budget_s
    while True:
        desc = ddb.describe_import(ImportArn=arn)["ImportTableDescription"]
        if desc["ImportStatus"] in ("COMPLETED", "FAILED", "CANCELLED"):
            return desc
        if time.monotonic() > stop_at:
            raise AssertionError(f"import was still {desc['ImportStatus']!r} when time ran out")
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:control",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """ImportTable refuses an on-demand table that also names provisioned throughput and creates
    no table; the same import without throughput loads every S3 row into an on-demand table.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TableCreationParameters.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-impod-")
    table = ctx.unique_name("sim2real-behav-impod-")

    bucket_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        bucket_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**bucket_args)
    ctx.on_cleanup(_guard(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    lines = "\n".join(json.dumps({"Item": rec}) for rec in _RECORDS) + "\n"
    s3.put_object(Bucket=bucket, Key=_KEY, Body=lines.encode())

    params = {
        "TableName": table,
        "AttributeDefinitions": [{"AttributeName": "ticket", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "ticket", "KeyType": "HASH"}],
        "BillingMode": "PAY_PER_REQUEST",
    }

    def start(creation: dict):
        return ddb.import_table(
            S3BucketSource={"S3Bucket": bucket, "S3KeyPrefix": "batch/"},
            InputFormat="DYNAMODB_JSON",
            TableCreationParameters=creation,
        )

    with_throughput = dict(
        params, ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1}
    )
    code, message = _refusal(lambda: start(with_throughput))
    assert code == "ValidationException", f"on-demand with throughput was refused as {code!r}"
    wanted = (
        "One or more parameter values were invalid: Neither ReadCapacityUnits nor "
        "WriteCapacityUnits can be specified when BillingMode is PAY_PER_REQUEST"
    )
    assert message == wanted, f"refusal message was {message!r}, expected {wanted!r}"
    code, _ = _refusal(lambda: ddb.describe_table(TableName=table))
    assert code == "ResourceNotFoundException", (
        f"the refused import left a readable table: DescribeTable answered {code!r}"
    )

    started = start(params)
    ctx.on_cleanup(_guard(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    arn = started["ImportTableDescription"]["ImportArn"]
    desc = _finished(ddb, ctx, arn)
    assert desc["ImportStatus"] == "COMPLETED", (
        f"the on-demand import ended {desc['ImportStatus']!r}: {desc.get('FailureMessage')!r}"
    )
    assert desc.get("ImportedItemCount") == len(_RECORDS), (
        f"ImportedItemCount was {desc.get('ImportedItemCount')!r}, expected {len(_RECORDS)}"
    )

    info = ddb.describe_table(TableName=table)["Table"]
    mode = info.get("BillingModeSummary", {}).get("BillingMode")
    assert mode == "PAY_PER_REQUEST", f"the imported table bills as {mode!r}"

    got = ddb.scan(TableName=table, ConsistentRead=True)["Items"]
    tickets = sorted(i["ticket"]["S"] for i in got)
    assert tickets == ["t-100", "t-200", "t-300"], f"the table holds tickets {tickets!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
