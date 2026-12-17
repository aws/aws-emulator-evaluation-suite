"""flow-destination-objects-encrypted-under-flow-key."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-destination-objects-encrypted-under-flow-key"
GROUP = "encryption"
SERVICES = ["appflow", "kms", "s3"]

_PRINCIPAL = "appflow.amazonaws.com"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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


def _create_flow(ctx, appflow, src: str, dst: str, prefix: str, kms_arn: str | None) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-{prefix}-")
    extra = {"kmsArn": kms_arn} if kms_arn else {}
    appflow.create_flow(
        flowName=name,
        triggerConfig={"triggerType": "OnDemand"},
        sourceFlowConfig={"connectorType": "S3", "sourceConnectorProperties": {"S3": {
            "bucketName": src, "bucketPrefix": "inbox",
            "s3InputFormatConfig": {"s3InputFileType": "CSV"}}}},
        destinationFlowConfigList=[{"connectorType": "S3", "destinationConnectorProperties": {"S3": {
            "bucketName": dst, "bucketPrefix": prefix,
            "s3OutputFormatConfig": {"fileType": "JSON"}}}}],
        tasks=[{"sourceFields": ["code", "label"], "connectorOperator": {"S3": "PROJECTION"},
                "taskType": "Filter"}]
        + [{"sourceFields": [f], "connectorOperator": {"S3": "NO_OP"}, "destinationField": f,
            "taskType": "Map", "taskProperties": {}} for f in ("code", "label")],
        tags={"sim2real": CHECK},
        **extra,
    )
    ctx.on_cleanup(_teardown(lambda f=name: appflow.delete_flow(flowName=f, forceDelete=True),
                             "ResourceNotFoundException"))
    return name


def _run_to_end(ctx, appflow, flow: str) -> dict:
    """Start ``flow`` and poll its execution record until it is Successful or Error."""
    execution = appflow.start_flow(flowName=flow)["executionId"]
    assert re.fullmatch(_UUID, execution), "StartFlow returned an executionId that is not a UUID"
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(300.0, left - 90.0))
    last = None
    while True:
        for rec in appflow.describe_flow_execution_records(flowName=flow)["flowExecutions"]:
            if rec["executionId"] == execution:
                last = rec
        if last and last["executionStatus"] in ("Successful", "Error"):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"run of {flow} did not finish; last record {last!r}")
        time.sleep(2)


def _written(s3, bucket: str, prefix: str) -> list[tuple[str, dict, str]]:
    out = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix + "/"):
        for obj in page.get("Contents", []):
            got = s3.get_object(Bucket=bucket, Key=obj["Key"])
            out.append((obj["Key"], got, got["Body"].read().decode()))
    return out


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A run writes its S3 destination objects with SSE-KMS under the flow's key: the customer
    managed key named at CreateFlow, or AppFlow's AWS managed key when none was named.

    Reference: https://docs.aws.amazon.com/appflow/latest/userguide/data-protection.html
    """
    kms, s3, appflow = ctx.client("kms"), ctx.client("s3"), ctx.client("appflow")
    meta = kms.create_key(
        Description="sim2real-xsvc appflow destination key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = meta["Arn"]
    key_shape = rf"arn:aws:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}"
    assert re.fullmatch(key_shape, key_arn), (
        "CreateKey returned an ARN not shaped like arn:aws:kms:<region>:<account>:key/<uuid>"
    )
    ctx.on_cleanup(lambda a=key_arn: kms.schedule_key_deletion(KeyId=a, PendingWindowInDays=7))

    src = _bucket(ctx, s3, "src", ["s3:ListBucket", "s3:GetObject"])
    dst = _bucket(ctx, s3, "dst", [
        "s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
        "s3:ListBucketMultipartUploads", "s3:GetBucketAcl", "s3:PutObjectAcl",
    ])
    rules = s3.get_bucket_encryption(Bucket=dst)["ServerSideEncryptionConfiguration"]["Rules"]
    algos = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in rules]
    assert algos == ["AES256"], f"the new destination bucket's default encryption is {algos!r}"
    s3.put_object(Bucket=src, Key="inbox/codes.csv", Body=b"code,label\nZ9,violet\n")
    expected_body = {"code": "Z9", "label": "violet"}

    own = _create_flow(ctx, appflow, src, dst, "own", key_arn)
    managed = _create_flow(ctx, appflow, src, dst, "managed", None)

    managed_arn = appflow.describe_flow(flowName=managed).get("kmsArn")
    aws_key = kms.describe_key(KeyId="alias/aws/appflow")["KeyMetadata"]
    assert managed_arn == aws_key["Arn"], (
        "a flow created without kmsArn does not report the key alias/aws/appflow resolves to"
    )
    assert aws_key["KeyManager"] == "AWS", (
        f"alias/aws/appflow names a key managed by {aws_key['KeyManager']!r}, expected 'AWS'"
    )

    for flow, prefix, want_key in ((own, "own", key_arn), (managed, "managed", managed_arn)):
        record = _run_to_end(ctx, appflow, flow)
        assert record["executionStatus"] == "Successful", f"run of the {prefix} flow: {record!r}"
        objects = _written(s3, dst, prefix)
        assert objects, f"the {prefix} flow's successful run wrote nothing under {prefix}/"
        for key, got, body in objects:
            assert got.get("ServerSideEncryption") == "aws:kms", (
                f"{key} is stored with {got.get('ServerSideEncryption')!r}, expected 'aws:kms'"
            )
            assert got.get("SSEKMSKeyId") == want_key, (
                f"{key} under the {prefix} flow is encrypted with "
                f"{'the other flow key' if got.get('SSEKMSKeyId') in (key_arn, managed_arn) else 'an unrelated key'}"
            )
            rows = [json.loads(line) for line in body.splitlines() if line.strip()]
            assert rows == [expected_body], f"{key} holds {rows!r}, expected [{expected_body!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
