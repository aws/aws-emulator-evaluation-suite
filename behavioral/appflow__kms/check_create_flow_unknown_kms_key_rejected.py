"""create-flow-unknown-kms-key-rejected."""
from __future__ import annotations

import json
import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-flow-unknown-kms-key-rejected"
GROUP = "encryption"
SERVICES = ["appflow", "kms"]

_PRINCIPAL = "appflow.amazonaws.com"
_KEY_NOT_FOUND = (
    "The request was rejected because a specified KMS ARN, or an ARN in a key policy, "
    "is either not valid or not found."
)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _bucket(ctx, s3, role: str, actions: list[str]) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-{role}-").lower()
    if ctx.region == "us-east-1":  # S3 refuses a LocationConstraint naming us-east-1
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _drop(b=name) -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=b):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=b, Key=obj["Key"])
        s3.delete_bucket(Bucket=b)

    ctx.on_cleanup(_teardown(_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=name, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": _PRINCIPAL},
            "Action": actions,
            "Resource": [f"arn:aws:s3:::{name}", f"arn:aws:s3:::{name}/*"],
        }],
    }))
    return name


def _flow_request(name: str, src: str, dst: str, key_arn: str) -> dict:
    return {
        "flowName": name,
        "kmsArn": key_arn,
        "triggerConfig": {"triggerType": "OnDemand"},
        "sourceFlowConfig": {"connectorType": "S3", "sourceConnectorProperties": {"S3": {
            "bucketName": src, "bucketPrefix": "feed",
            "s3InputFormatConfig": {"s3InputFileType": "CSV"}}}},
        "destinationFlowConfigList": [{"connectorType": "S3", "destinationConnectorProperties": {"S3": {
            "bucketName": dst, "bucketPrefix": "landed",
            "s3OutputFormatConfig": {"fileType": "JSON"}}}}],
        "tasks": [{"sourceFields": ["city"], "connectorOperator": {"S3": "PROJECTION"},
                   "taskType": "Filter"},
                  {"sourceFields": ["city"], "connectorOperator": {"S3": "NO_OP"},
                   "destinationField": "city", "taskType": "Map", "taskProperties": {}}],
        "tags": {"sim2real": CHECK},
    }


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFlow naming a key ARN in this account and Region that KMS has no key for is refused
    with ResourceNotFoundException and creates no flow; the same request naming a real key succeeds.

    Reference: https://docs.aws.amazon.com/appflow/1.0/APIReference/API_CreateFlow.html
    """
    kms, s3, appflow = ctx.client("kms"), ctx.client("s3"), ctx.client("appflow")
    src = _bucket(ctx, s3, "src", ["s3:ListBucket", "s3:GetObject"])
    dst = _bucket(ctx, s3, "dst", [
        "s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
        "s3:ListBucketMultipartUploads", "s3:GetBucketAcl", "s3:PutObjectAcl",
    ])
    s3.put_object(Bucket=src, Key="feed/cities.csv", Body=b"city\nOslo\n")

    meta = kms.create_key(
        Description="sim2real-xsvc appflow control key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = meta["Arn"]
    ctx.on_cleanup(lambda a=key_arn: kms.schedule_key_deletion(KeyId=a, PendingWindowInDays=7))
    assert re.fullmatch(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", key_arn), (
        f"CreateKey returned Arn {key_arn!r}, not a key ARN in this account and Region"
    )
    partition = key_arn.split(":")[1]

    missing_key = f"arn:{partition}:kms:{ctx.region}:{ctx.account}:key/{uuid.uuid4()}"
    unknown = _refusal(lambda: kms.describe_key(KeyId=missing_key))
    assert unknown == ("NotFoundException", f"Key '{missing_key}' does not exist"), (
        f"DescribeKey on the unused key id answered {unknown!r}"
    )

    refused = ctx.unique_name("sim2real-xsvc-nokey-")
    # Registered first: a target that wrongly accepts the request leaves a flow to delete.
    ctx.on_cleanup(_teardown(lambda f=refused: appflow.delete_flow(flowName=f, forceDelete=True),
                             "ResourceNotFoundException"))
    got = _refusal(lambda: appflow.create_flow(**_flow_request(refused, src, dst, missing_key)))
    assert got == ("ResourceNotFoundException", _KEY_NOT_FOUND), (
        f"CreateFlow with an unknown key answered {got!r}"
    )
    absent = _refusal(lambda: appflow.describe_flow(flowName=refused))
    assert absent == ("ResourceNotFoundException", f"There is no flow with the name {refused}"), (
        f"DescribeFlow after the refused create answered {absent!r}"
    )

    accepted = ctx.unique_name("sim2real-xsvc-withkey-")
    created = appflow.create_flow(**_flow_request(accepted, src, dst, key_arn))
    ctx.on_cleanup(_teardown(lambda f=accepted: appflow.delete_flow(flowName=f, forceDelete=True),
                             "ResourceNotFoundException"))
    assert created.get("flowStatus") == "Active", (
        f"the on-demand control flow reported status {created.get('flowStatus')!r}, expected 'Active'"
    )
    read = appflow.describe_flow(flowName=accepted)
    assert read.get("kmsArn") == key_arn, (
        f"the control flow reports kmsArn {read.get('kmsArn')!r}, not its own key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
