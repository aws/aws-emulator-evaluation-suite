"""sync-invoke-encryption-context-over-ten-entries-rejected."""
from __future__ import annotations

import json
import struct
import time
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sync-invoke-encryption-context-over-ten-entries-rejected"
GROUP = "negative-classes"
SERVICES = ["bedrock-data-automation-runtime"]


_LENGTH_REFUSAL = (
    "1 validation error detected: Value at 'encryptionConfiguration.kmsEncryptionContext' failed "
    "to satisfy constraint: Member must have length less than or equal to 10"
)


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _checker_png(side: int) -> bytes:
    """A small RGB PNG of alternating dark and light squares."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(kind + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)

    raw = b""
    for y in range(side):
        raw += b"\x00" + b"".join(
            bytes((20, 20, 20)) if (x // 4 + y // 4) % 2 else bytes((235, 235, 235))
            for x in range(side)
        )
    header = struct.pack(">IIBBBBB", side, side, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


def _drain_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _await_project(ctrl, project_arn: str, ctx) -> None:
    """Poll the project until it leaves IN_PROGRESS; it must end COMPLETED."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(180.0, left - 120.0))
    while True:
        status = ctrl.get_data_automation_project(projectArn=project_arn)["project"]["status"]
        if status != "IN_PROGRESS":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"project still {status!r} when the wait ran out")
        time.sleep(2)
    assert status == "COMPLETED", f"project status {status!r}, expected COMPLETED"


def _refusal(call):
    """The (code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded where a refusal was expected")


def _keys(s3, bucket: str) -> list:
    listed = s3.list_objects_v2(Bucket=bucket)
    return sorted(item["Key"] for item in listed.get("Contents", []))


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """InvokeDataAutomation refuses an encryption context of 11 pairs with the map-length error and
    writes nothing; 10 pairs on the same key are accepted and the result lands under the prefix.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_data-automation-runtime_EncryptionConfiguration.html
    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/encryption-bda.html
    """
    bda = ctx.client("bedrock-data-automation-runtime")
    ctrl = ctx.client("bedrock-data-automation")
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    # The US cross-Region inference profile BDA publishes for US source Regions.
    profile_arn = (
        f"arn:aws:bedrock:{ctx.region}:{ctx.account}:data-automation-profile/us.data-automation-v1"
    )

    key_arn = kms.create_key(
        Description="sim2real-bda-ctx10 encryption context bound",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    # Registered first so it runs last, after every use of the key has finished.
    ctx.on_cleanup(
        _teardown(
            lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7),
            "NotFoundException",
        )
    )

    project_arn = ctrl.create_data_automation_project(
        projectName=ctx.unique_name("sim2real-bda-ctx10-").replace("_", "-")[:100],
        projectStage="LIVE",
        projectType="SYNC",
        standardOutputConfiguration={},
        tags=[{"key": "sim2real", "value": CHECK}],
    )["projectArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: ctrl.delete_data_automation_project(projectArn=project_arn),
            "ResourceNotFoundException",
        )
    )
    _await_project(ctrl, project_arn, ctx)

    bucket = ctx.unique_name("sim2real-bda-ctx10-").replace("_", "-").lower()[:63]
    create = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drain_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="source/checker.png", Body=_checker_png(48))

    def invoke(pairs: int, prefix: str):
        context = {f"purpose-{i:02d}": f"label-{i:02d}" for i in range(pairs)}
        return bda.invoke_data_automation(
            inputConfiguration={"s3Uri": f"s3://{bucket}/source/checker.png"},
            dataAutomationProfileArn=profile_arn,
            dataAutomationConfiguration={"dataAutomationProjectArn": project_arn},
            encryptionConfiguration={"kmsKeyId": key_arn, "kmsEncryptionContext": context},
            outputConfiguration={"s3Uri": f"s3://{bucket}/{prefix}"},
        )

    code, message = _refusal(lambda: invoke(11, "eleven"))
    assert (code, message) == ("ValidationException", _LENGTH_REFUSAL), (
        f"expected the kmsEncryptionContext length refusal, got {(code, message)!r}"
    )
    after_refusal = _keys(s3, bucket)
    assert after_refusal == ["source/checker.png"], (
        f"a refused invocation must write nothing; bucket holds {after_refusal!r}"
    )

    accepted = invoke(10, "ten")
    written_uri = accepted["outputConfiguration"]["s3Uri"]
    assert written_uri.startswith(f"s3://{bucket}/ten/"), (
        f"output location {written_uri!r} is not under the requested prefix"
    )
    result_key = written_uri[len(f"s3://{bucket}/"):] + "/result.json"
    written = [k for k in _keys(s3, bucket) if k != "source/checker.png"]
    assert result_key in written, f"expected {result_key!r} among the written objects, got {written!r}"
    report = json.loads(s3.get_object(Bucket=bucket, Key=result_key)["Body"].read())
    assert report["semanticModality"] == "IMAGE", (
        f"result.json reports semanticModality {report['semanticModality']!r}, expected IMAGE"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
