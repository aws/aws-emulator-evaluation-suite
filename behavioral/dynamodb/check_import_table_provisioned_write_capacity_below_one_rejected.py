"""import-table-provisioned-write-capacity-below-one-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-table-provisioned-write-capacity-below-one-rejected"
GROUP = "import-validation"
SERVICES = ["dynamodb"]

_ROWS = [
    {"sku": {"S": "lamp-01"}, "shelf": {"N": "4"}},
    {"sku": {"S": "desk-02"}, "shelf": {"N": "9"}},
]
_OBJECT_KEY = "seed/rows.json"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete the imported table once it has left CREATING, then wait until it is gone."""
    for _ in range(300):
        # A table still CREATING refuses deletion; a missing one raises not-found here.
        if ddb.describe_table(TableName=name)["Table"]["TableStatus"] != "CREATING":
            break
        time.sleep(2)
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _empty_bucket(s3, bucket: str) -> None:
    s3.delete_object(Bucket=bucket, Key=_OBJECT_KEY)
    s3.delete_bucket(Bucket=bucket)


def _import_status(ddb, ctx, import_arn: str) -> dict:
    """The import's description once it reaches a terminal status, within the check's budget."""
    left = ctx.time_left()
    # Leave room for the table and bucket teardown after the wait.
    _budget_s = 900.0 if left is None else max(30.0, left - 120.0)
    deadline = time.monotonic() + _budget_s
    while True:
        desc = ddb.describe_import(ImportArn=import_arn)["ImportTableDescription"]
        if desc["ImportStatus"] in ("COMPLETED", "FAILED", "CANCELLED"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"import still {desc['ImportStatus']!r} at the deadline")
        time.sleep(2)


def _imports_for(ddb, table_arn: str) -> list[str]:
    arns: list[str] = []
    kwargs = {"TableArn": table_arn}
    while True:
        page = ddb.list_imports(**kwargs)
        arns.extend(s["ImportArn"] for s in page.get("ImportSummaryList", []))
        token = page.get("NextToken")
        if not token:
            return arns
        kwargs["NextToken"] = token


def _listed_once_shown(ddb, ctx, table_arn: str, import_arn: str) -> list[str]:
    """The table's listed imports, polled until ``import_arn`` appears or the wait runs out."""
    left = ctx.time_left()
    _budget_s = 60.0 if left is None else max(10.0, min(60.0, left - 120.0))
    deadline = time.monotonic() + _budget_s
    while True:
        arns = _imports_for(ddb, table_arn)
        if import_arn in arns:
            return arns
        if time.monotonic() > deadline:
            raise AssertionError(f"the completed import was not listed ({len(arns)} listed)")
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
    """ImportTable refuses a provisioned table with 0 write capacity units and creates nothing,
    while the same import at 1 unit builds a 1/1 provisioned table holding the S3 rows.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_ImportTable.html
    """
    ddb = ctx.client("dynamodb")
    unchecked = ctx.client("dynamodb", config=Config(parameter_validation=False))
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-imp-")
    table = ctx.unique_name("sim2real-behav-impwcu-")

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    body = "".join(json.dumps({"Item": row}) + "\n" for row in _ROWS)
    s3.put_object(Bucket=bucket, Key=_OBJECT_KEY, Body=body.encode())

    def _import(write_units: int):
        return unchecked.import_table(
            S3BucketSource={"S3Bucket": bucket, "S3KeyPrefix": _OBJECT_KEY},
            InputFormat="DYNAMODB_JSON",
            InputCompressionType="NONE",
            TableCreationParameters={
                "TableName": table,
                "AttributeDefinitions": [{"AttributeName": "sku", "AttributeType": "S"}],
                "KeySchema": [{"AttributeName": "sku", "KeyType": "HASH"}],
                "BillingMode": "PROVISIONED",
                "ProvisionedThroughput": {"ReadCapacityUnits": 1, "WriteCapacityUnits": write_units},
            },
        )

    code, message = _error(lambda: _import(0))
    assert code == "ValidationException", f"0 write capacity units was refused with {code!r}"
    expected = (
        "1 validation error detected: Value '0' at "
        "'tableCreationParameters.provisionedThroughput.writeCapacityUnits' failed to satisfy "
        "constraint: Member must have value greater than or equal to 1"
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    code, _ = _error(lambda: ddb.describe_table(TableName=table))
    assert code == "ResourceNotFoundException", (
        f"after the refused import, reading the table gave {code!r} rather than not-found"
    )

    accepted = _import(1)
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    import_arn = accepted["ImportTableDescription"]["ImportArn"]
    done = _import_status(ddb, ctx, import_arn)
    assert done["ImportStatus"] == "COMPLETED", (
        f"the import at 1 write capacity unit ended {done['ImportStatus']!r}: "
        f"{done.get('FailureCode')!r} {done.get('FailureMessage')!r}"
    )
    assert done.get("ImportedItemCount") == len(_ROWS), (
        f"ImportedItemCount was {done.get('ImportedItemCount')!r}, expected {len(_ROWS)}"
    )

    described = ddb.describe_table(TableName=table)["Table"]
    throughput = described["ProvisionedThroughput"]
    units = (throughput["ReadCapacityUnits"], throughput["WriteCapacityUnits"])
    assert units == (1, 1), f"the imported table has read/write units {units!r}, expected (1, 1)"

    item = ddb.get_item(TableName=table, Key={"sku": {"S": "desk-02"}}, ConsistentRead=True)
    assert item.get("Item") == _ROWS[1], f"imported row read back as {item.get('Item')!r}"

    arns = _listed_once_shown(ddb, ctx, described["TableArn"], import_arn)
    # The refused request built nothing, so the accepted import is the table's only one.
    assert arns == [import_arn], (
        f"the table lists {len(arns)} import(s), expected only the accepted one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
