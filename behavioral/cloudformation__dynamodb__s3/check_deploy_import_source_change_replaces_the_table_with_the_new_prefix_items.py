"""deploy-import-source-change-replaces-the-table-with-the-new-prefix-items."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-import-source-change-replaces-the-table-with-the-new-prefix-items"
GROUP = "deploy"
SERVICES = ["cloudformation", "dynamodb", "s3"]

_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED", "UPDATE_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}
_BATCHES = {
    "spring/": "sensor,reading\nt-01,cold\nt-02,mild\n",
    "autumn/": "sensor,reading\nt-07,windy\n",
}


def _body(bucket: str, prefix: str) -> str:
    """A table CloudFormation names itself, loaded from the CSV objects under one S3 prefix."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Readings": {
                "Type": "AWS::DynamoDB::Table",
                "Properties": {
                    "BillingMode": "PAY_PER_REQUEST",
                    "AttributeDefinitions": [{"AttributeName": "sensor", "AttributeType": "S"}],
                    "KeySchema": [{"AttributeName": "sensor", "KeyType": "HASH"}],
                    "ImportSourceSpecification": {
                        "InputFormat": "CSV",
                        "S3BucketSource": {"S3Bucket": bucket, "S3KeyPrefix": prefix},
                    },
                    "Tags": [{"Key": "sim2real", "Value": bucket}],
                },
            },
        },
        "Outputs": {"Loaded": {"Value": {"Ref": "Readings"}}},
    })


def _settle(cfn, stack: str, budget_s: float) -> dict:
    """Poll the stack until it leaves every in-progress status."""
    deadline = time.monotonic() + budget_s
    while True:
        found = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if found["StackStatus"] in _SETTLED:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {found['StackStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _planned(cfn, stack: str, change_set: str, budget_s: float) -> dict:
    """Poll the change set until CloudFormation has finished computing it."""
    deadline = time.monotonic() + budget_s
    while True:
        plan = cfn.describe_change_set(StackName=stack, ChangeSetName=change_set)
        if plan["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return plan
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {plan['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _rows(ddb, table: str) -> dict:
    """Every item of ``table`` as sensor -> reading, read consistently across all pages."""
    seen = {}
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        for item in page["Items"]:
            seen[item["sensor"]["S"]] = item["reading"]["S"]
    return seen


def _until_gone(ddb, table: str, budget_s: float) -> tuple[str, str]:
    """Poll DescribeTable until the table is refused as not found; return that refusal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"table {table!r} still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cfn, stack: str, budget_s: float) -> None:
    try:
        cfn.delete_stack(StackName=stack)
        end = _settle(cfn, stack, budget_s)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError" and "does not exist" in str(exc):
            return
        raise
    if end["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end['StackStatus']!r}")


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise


def _left(ctx, cap: float) -> float:
    remaining = ctx.time_left()
    return cap if remaining is None else max(30.0, min(cap, remaining - 30.0))


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """ImportSourceSpecification is create-only: pointing it at another S3 prefix plans and performs
    a replacement, a new table loaded from the new prefix alone, and the first table is deleted.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-dynamodb-table-importsourcespecification.html
    """
    cfn = ctx.client("cloudformation")
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-imprepl-").lower()
    stack = ctx.unique_name("sim2real-xsvc-imprepl-")

    placement = {}
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": stack}]})
    for prefix, text in _BATCHES.items():
        s3.put_object(Bucket=bucket, Key=f"{prefix}part-0.csv", Body=text.encode())

    ctx.on_cleanup(lambda: _drop_stack(cfn, stack, _left(ctx, 900)))
    cfn.create_stack(StackName=stack, TemplateBody=_body(bucket, "spring/"),
                     Tags=[{"Key": "sim2real", "Value": stack}])
    built = _settle(cfn, stack, _left(ctx, 900))
    assert built["StackStatus"] == "CREATE_COMPLETE", f"the import stack ended {built['StackStatus']!r}"
    first = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Readings")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert _rows(ddb, first) == {"t-01": "cold", "t-02": "mild"}, (
        f"the first table holds {_rows(ddb, first)!r}"
    )

    change_set = ctx.unique_name("sim2real-reimport-")
    cfn.create_change_set(StackName=stack, ChangeSetName=change_set,
                          TemplateBody=_body(bucket, "autumn/"), ChangeSetType="UPDATE",
                          Tags=[{"Key": "sim2real", "Value": stack}])
    plan = _planned(cfn, stack, change_set, _left(ctx, 300))
    assert plan["Status"] == "CREATE_COMPLETE", f"the prefix change set ended {plan['Status']!r}"
    changes = [c["ResourceChange"] for c in plan["Changes"]]
    summary = [(c["LogicalResourceId"], c["Action"], c["Replacement"]) for c in changes]
    assert summary == [("Readings", "Modify", "True")], f"the prefix change plans {summary!r}"
    named = [d["Target"] for d in changes[0]["Details"]
             if d["Target"].get("Name") == "ImportSourceSpecification"]
    assert [t.get("RequiresRecreation") for t in named] == ["Always"], (
        f"the ImportSourceSpecification change carries {named!r}; expected recreation Always"
    )

    cfn.execute_change_set(StackName=stack, ChangeSetName=change_set)
    updated = _settle(cfn, stack, _left(ctx, 900))
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"the prefix update ended {updated['StackStatus']!r}"
    )
    second = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Readings")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert second != first, "the stack kept the same physical table after a create-only change"
    outputs = {o["OutputKey"]: o["OutputValue"] for o in updated.get("Outputs", [])}
    assert outputs.get("Loaded") == second, "Ref does not resolve to the replacement table"
    assert _rows(ddb, second) == {"t-07": "windy"}, (
        f"the replacement table holds {_rows(ddb, second)!r}; expected only the new prefix's row"
    )

    assert _until_gone(ddb, first, _left(ctx, 300)) == (
        "ResourceNotFoundException", f"Requested resource not found: Table: {first} not found"
    ), "the replaced table did not answer not found once the update completed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
