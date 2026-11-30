"""deploy-bucket-default-encryption-algorithm-outside-template-enum-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-bucket-default-encryption-algorithm-outside-template-enum-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_SETTLED = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}
_ALGO_PATH = (
    "/Resources/Sealed/Properties/BucketEncryption/ServerSideEncryptionConfiguration/0"
    "/ServerSideEncryptionByDefault/SSEAlgorithm"
)
_HEAD_MISSING = ("404", "Not Found")


def _stack_body(bucket: str, algorithm: str) -> str:
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Sealed": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {
                        "BucketName": bucket,
                        "BucketEncryption": {
                            "ServerSideEncryptionConfiguration": [
                                {"ServerSideEncryptionByDefault": {"SSEAlgorithm": algorithm}}
                            ]
                        },
                    },
                }
            },
        }
    )


def _settle(cfn, stack: str) -> str:
    """Poll until the stack leaves its in-progress states; return the final status."""
    give_up = time.monotonic() + 420
    status = None
    while time.monotonic() < give_up:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        time.sleep(2)
    raise AssertionError(f"stack never settled; last status {status!r}")


def _validation_paths(cfn, stack: str) -> list[tuple]:
    """(logical id, path, reason) of each VALIDATION_ERROR operation event of the stack."""
    hits: list[tuple] = []
    args = {"StackName": stack}
    while True:
        resp = cfn.describe_events(**args)
        hits.extend(
            (ev.get("LogicalResourceId"), ev.get("ValidationPath"), ev.get("ValidationStatusReason"))
            for ev in resp["OperationEvents"]
            if ev.get("EventType") == "VALIDATION_ERROR"
        )
        if not resp.get("NextToken"):
            return hits
        args["NextToken"] = resp["NextToken"]


def _remove_stack(cfn, stack: str) -> None:
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _purge_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker so the stack can remove the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError raised by fn; success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"call was expected to be refused but returned {out!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A template's default SSEAlgorithm must be aws:kms, AES256 or aws:kms:dsse: aws:fsx fails
    validation and creates no bucket, while AES256 deploys and encrypts each new object with SSE-S3.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    ok_bucket = ctx.unique_name("sim2real-xsvc-sse-")
    ok_stack = ctx.unique_name("sim2real-xsvc-sse-ok-")
    cfn.create_stack(StackName=ok_stack, TemplateBody=_stack_body(ok_bucket, "AES256"), Tags=labels)
    ctx.on_cleanup(lambda: _remove_stack(cfn, ok_stack))
    ctx.on_cleanup(lambda: _purge_bucket(s3, ok_bucket))
    status = _settle(cfn, ok_stack)
    assert status == "CREATE_COMPLETE", f"AES256 stack: expected CREATE_COMPLETE, got {status!r}"
    rules = s3.get_bucket_encryption(Bucket=ok_bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    algos = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in rules]
    assert algos == ["AES256"], f"bucket default encryption: expected ['AES256'], got {algos!r}"
    put = s3.put_object(Bucket=ok_bucket, Key="sealed.bin", Body=b"default-encrypted bytes")
    assert put.get("ServerSideEncryption") == "AES256", (
        f"PutObject without SSE headers should report AES256, got {put.get('ServerSideEncryption')!r}"
    )
    head = s3.head_object(Bucket=ok_bucket, Key="sealed.bin")
    assert head.get("ServerSideEncryption") == "AES256", (
        f"HeadObject should report AES256 at rest, got {head.get('ServerSideEncryption')!r}"
    )

    bad_bucket = ctx.unique_name("sim2real-xsvc-sse-")
    bad_stack = ctx.unique_name("sim2real-xsvc-sse-bad-")
    cfn.create_stack(StackName=bad_stack, TemplateBody=_stack_body(bad_bucket, "aws:fsx"), Tags=labels)
    ctx.on_cleanup(lambda: _remove_stack(cfn, bad_stack))
    status = _settle(cfn, bad_stack)
    assert status == "ROLLBACK_COMPLETE", f"aws:fsx stack: expected ROLLBACK_COMPLETE, got {status!r}"
    found = _validation_paths(cfn, bad_stack)
    located = [(lid, path) for lid, path, _ in found]
    assert located == [("Sealed", _ALGO_PATH)], (
        f"aws:fsx stack: expected one validation error at {_ALGO_PATH!r}, got {found!r}"
    )
    left = [r["LogicalResourceId"] for r in cfn.list_stack_resources(StackName=bad_stack)["StackResourceSummaries"]]
    assert left == [], f"aws:fsx stack must provision nothing, got {left!r}"
    got = _refusal(lambda: s3.head_bucket(Bucket=bad_bucket))
    assert got == _HEAD_MISSING, f"aws:fsx stack's bucket must not exist {_HEAD_MISSING!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
