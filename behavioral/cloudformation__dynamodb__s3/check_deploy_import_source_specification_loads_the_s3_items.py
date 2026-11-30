"""deploy-import-source-specification-loads-the-s3-items."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-import-source-specification-loads-the-s3-items"
GROUP = "deploy"
SERVICES = ["cloudformation", "dynamodb", "s3"]


def _wait(cf, stack_id: str, budget_s: float = 600.0) -> dict:
    """The stack once it leaves every *_IN_PROGRESS state."""
    deadline = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s}s")
        time.sleep(4)


def _delete_stack(cf, stack_id: str):
    """A cleanup that deletes the stack and raises unless it reaches DELETE_COMPLETE."""

    def run_delete() -> None:
        cf.delete_stack(StackName=stack_id)
        status = _wait(cf, stack_id)["StackStatus"]
        if status != "DELETE_COMPLETE":
            raise AssertionError(f"stack delete ended {status!r}")

    return run_delete


def _failure_reasons(cf, stack_id: str) -> list:
    reasons = []
    for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        reasons += [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                    for e in page["StackEvents"] if e["ResourceStatus"].endswith("_FAILED")]
    return reasons


def _empty_bucket(s3, bucket: str):
    def run_empty() -> None:
        try:
            for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    return run_empty


def _template(name: str, bucket: str) -> str:
    """A table created from a CSV prefix in S3 through ImportSourceSpecification."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Table": {"Type": "AWS::DynamoDB::Table", "Properties": {
            "TableName": name,
            "BillingMode": "PAY_PER_REQUEST",
            "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
            "ImportSourceSpecification": {"InputFormat": "CSV",
                                          "S3BucketSource": {"S3Bucket": bucket, "S3KeyPrefix": "in/"}},
            "Tags": [{"Key": "sim2real", "Value": name}],
        }}},
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A table declared with ImportSourceSpecification is created from its S3 CSV objects, so
    every row is readable once the stack reaches CREATE_COMPLETE.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-dynamodb-table-importsourcespecification.html
    """
    cf = ctx.client("cloudformation")
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-deploy-imp-")
    params = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=name, **params)
    ctx.on_cleanup(_empty_bucket(s3, name))
    s3.put_object(Bucket=name, Key="in/rows.csv", Body=b"pk,name\na,alice\nb,bob\n")

    stack_id = cf.create_stack(StackName=name, TemplateBody=_template(name, name))["StackId"]
    ctx.on_cleanup(_delete_stack(cf, stack_id))
    stack = _wait(cf, stack_id, budget_s=1500)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {stack['StackStatus']!r}: {_failure_reasons(cf, stack_id)!r}"
    )
    rows = {i["pk"]["S"]: i["name"]["S"] for i in ddb.scan(TableName=name, ConsistentRead=True)["Items"]}
    assert rows == {"a": "alice", "b": "bob"}, f"the imported table holds {rows!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
