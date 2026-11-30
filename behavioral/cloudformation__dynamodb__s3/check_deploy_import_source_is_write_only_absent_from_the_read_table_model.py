"""deploy-import-source-is-write-only-absent-from-the-read-table-model."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-import-source-is-write-only-absent-from-the-read-table-model"
GROUP = "deploy"
SERVICES = ["cloudformation", "dynamodb", "s3"]

_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _body(table: str, bucket: str) -> str:
    """A named table loaded from the CSV objects under one S3 prefix."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Stock": {
                "Type": "AWS::DynamoDB::Table",
                "Properties": {
                    "TableName": table,
                    "BillingMode": "PAY_PER_REQUEST",
                    "AttributeDefinitions": [{"AttributeName": "bin", "AttributeType": "S"}],
                    "KeySchema": [{"AttributeName": "bin", "KeyType": "HASH"}],
                    "ImportSourceSpecification": {
                        "InputFormat": "CSV",
                        "S3BucketSource": {"S3Bucket": bucket, "S3KeyPrefix": "seed/"},
                    },
                    "Tags": [{"Key": "sim2real", "Value": table}],
                },
            },
        },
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


def _drift_of(cfn, stack: str, logical: str, budget_s: float) -> dict:
    """Run resource drift detection for one resource and return its finished record."""
    detection = cfn.detect_stack_drift(StackName=stack, LogicalResourceIds=[logical])
    deadline = time.monotonic() + budget_s
    while True:
        state = cfn.describe_stack_drift_detection_status(
            StackDriftDetectionId=detection["StackDriftDetectionId"])
        if state["DetectionStatus"] != "DETECTION_IN_PROGRESS":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"drift detection still running after {budget_s:.0f}s")
        time.sleep(2)
    assert state["DetectionStatus"] == "DETECTION_COMPLETE", (
        f"drift detection ended {state['DetectionStatus']!r}"
    )
    found = cfn.describe_stack_resource_drifts(StackName=stack)["StackResourceDrifts"]
    mine = [d for d in found if d["LogicalResourceId"] == logical]
    assert len(mine) == 1, f"drift detection reported {len(mine)} records for {logical!r}"
    return mine[0]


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


def _drop_table(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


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


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """ImportSourceSpecification is write-only: the create runs the S3 import and loads its rows,
    yet the table model CloudFormation reads back carries every other declared property but not it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-dynamodb-table-importsourcespecification.html
    """
    cfn = ctx.client("cloudformation")
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-impwo-").lower()
    stack = ctx.unique_name("sim2real-xsvc-impwo-")
    table = ctx.unique_name("sim2real-xsvc-stock-")

    placement = {}
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": stack}]})
    s3.put_object(Bucket=bucket, Key="seed/bins.csv", Body=b"bin,count\nb-4,12\nb-5,0\nb-6,7\n")

    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack, _left(ctx, 900)))
    cfn.create_stack(StackName=stack, TemplateBody=_body(table, bucket),
                     Tags=[{"Key": "sim2real", "Value": stack}])
    built = _settle(cfn, stack, _left(ctx, 900))
    assert built["StackStatus"] == "CREATE_COMPLETE", f"the import stack ended {built['StackStatus']!r}"

    loaded = {}
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        loaded.update({i["bin"]["S"]: i["count"]["S"] for i in page["Items"]})
    assert loaded == {"b-4": "12", "b-5": "0", "b-6": "7"}, f"the imported table holds {loaded!r}"

    arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    imports = ddb.list_imports(TableArn=arn)["ImportSummaryList"]
    assert [i["ImportStatus"] for i in imports] == ["COMPLETED"], (
        f"DynamoDB lists the table's imports with statuses {[i['ImportStatus'] for i in imports]!r}"
    )
    record = ddb.describe_import(ImportArn=imports[0]["ImportArn"])["ImportTableDescription"]
    source = (record["S3BucketSource"]["S3Bucket"], record["S3BucketSource"].get("S3KeyPrefix"))
    assert source == (bucket, "seed/"), f"the import read from bucket and prefix {source!r}"
    assert record["ImportedItemCount"] == 3, f"the import counted {record['ImportedItemCount']!r} items"

    drift = _drift_of(cfn, stack, "Stock", _left(ctx, 300))
    assert drift["StackResourceDriftStatus"] == "IN_SYNC", (
        f"the untouched table reads as {drift['StackResourceDriftStatus']!r}"
    )
    actual = json.loads(drift["ActualProperties"])
    assert actual.get("TableName") == table, f"the read model names {actual.get('TableName')!r}"
    assert actual.get("KeySchema") == [{"AttributeName": "bin", "KeyType": "HASH"}], (
        f"the read model's KeySchema is {actual.get('KeySchema')!r}"
    )
    assert actual.get("BillingMode") == "PAY_PER_REQUEST", (
        f"the read model's BillingMode is {actual.get('BillingMode')!r}"
    )
    assert actual.get("AttributeDefinitions") == [{"AttributeName": "bin", "AttributeType": "S"}], (
        f"the read model's AttributeDefinitions are {actual.get('AttributeDefinitions')!r}"
    )
    assert actual.get("Tags") == [{"Key": "sim2real", "Value": table}], (
        f"the read model carries {len(actual.get('Tags') or [])} tags, expected the one declared"
    )
    assert "ImportSourceSpecification" not in actual, (
        f"the read model returned ImportSourceSpecification {actual['ImportSourceSpecification']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
