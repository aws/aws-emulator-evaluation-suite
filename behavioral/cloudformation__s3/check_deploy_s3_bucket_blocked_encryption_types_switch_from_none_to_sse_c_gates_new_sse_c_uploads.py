"""deploy-s3-bucket-blocked-encryption-types-switch-from-none-to-sse-c-gates-new-sse-c-uploads."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-s3-bucket-blocked-encryption-types-switch-from-none-to-sse-c-gates-new-sse-c-uploads"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

PRE = "pre-block.bin"
POST = "post-block.bin"


def _template(bucket: str, blocked: str) -> str:
    rule = {
        "ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
        "BlockedEncryptionTypes": {"EncryptionType": [blocked]},
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vault": {
                "Type": "AWS::S3::Bucket",
                "Properties": {
                    "BucketName": bucket,
                    "BucketEncryption": {"ServerSideEncryptionConfiguration": [rule]},
                },
            },
        },
    })


def _settle(cf, stack_id: str, goal: str, budget_s: float = 600.0) -> None:
    """Poll until the stack is out of every *_IN_PROGRESS status; it must be ``goal``."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            assert status == goal, f"stack finished as {status!r}, expected {goal!r}"
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(3)


def _remove_stack(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    _settle(cf, stack_id, "DELETE_COMPLETE")


def _drain(s3, bucket: str) -> None:
    """Delete every object version in ``bucket``; NoSuchBucket means nothing is left."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                left = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
                if left:
                    raise RuntimeError(f"{len(left)} object(s) survived DeleteObjects: {left[:2]!r}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _blocked(s3, bucket: str) -> list:
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert len(rules) == 1, f"expected one encryption rule, got {rules!r}"
    return rules[0]["BlockedEncryptionTypes"]["EncryptionType"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:data-plane",
      "concern:negative-classes", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A stack bucket blocking NONE accepts SSE-C uploads; updating it to block SSE-C refuses new
    SSE-C writes while plain writes and reads of the earlier SSE-C object with its key still work.
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-xsvc-ssecb")
    bucket = ctx.unique_name("sim2real-xsvc-ssecb-b")
    key = hashlib.sha256(bucket.encode()).digest()
    ssec = {"SSECustomerAlgorithm": "AES256", "SSECustomerKey": key}

    stack_id = cf.create_stack(
        StackName=stack, TemplateBody=_template(bucket, "NONE"),
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cf, sid))
    ctx.on_cleanup(lambda b=bucket: _drain(s3, b))
    _settle(cf, stack_id, "CREATE_COMPLETE")
    assert _blocked(s3, bucket) == ["NONE"], f"blocked types after create: {_blocked(s3, bucket)!r}"

    early = b"written while SSE-C is allowed"
    put = s3.put_object(Bucket=bucket, Key=PRE, Body=early, **ssec)
    assert put["SSECustomerAlgorithm"] == "AES256", f"SSE-C put answered {put!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(bucket, "SSE-C"))
    _settle(cf, stack_id, "UPDATE_COMPLETE")
    assert _blocked(s3, bucket) == ["SSE-C"], f"blocked types after update: {_blocked(s3, bucket)!r}"

    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    expected = (
        "AccessDenied",
        f'User: {caller} is not authorized to perform: s3:PutObject on resource: '
        f'"arn:{partition}:s3:::{bucket}/{POST}" because this bucket has blocked upload requests '
        "that specify Server Side Encryption with Customer provided keys (SSE-C). "
        "Please specify a different server-side encryption type.",
    )
    refused = _refusal(lambda: s3.put_object(Bucket=bucket, Key=POST, Body=b"late", **ssec))
    assert refused == expected, f"blocked SSE-C put answered {refused[0]!r} / {refused[1][-160:]!r}"
    absent = _refusal(lambda: s3.head_object(Bucket=bucket, Key=POST))
    assert absent == ("404", "Not Found"), f"the refused key answered head with {absent!r}"

    plain = s3.put_object(Bucket=bucket, Key=POST, Body=b"plain")
    assert plain["ServerSideEncryption"] == "AES256", f"plain put answered {plain!r}"
    back = s3.get_object(Bucket=bucket, Key=PRE, **ssec)["Body"].read()
    assert back == early, f"the pre-block SSE-C object read back as {back!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
