"""sync-invoke-output-s3uri-with-brace-in-path-rejected."""
from __future__ import annotations

import struct
import time
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sync-invoke-output-s3uri-with-brace-in-path-rejected"
GROUP = "negative-classes"
SERVICES = ["bedrock-data-automation-runtime"]

_PATTERN_REFUSAL = (
    "1 validation error detected: Value at 'outputConfiguration.s3Uri' failed to satisfy "
    "constraint: Member must satisfy regular expression pattern: "
    r"""s3://[a-z0-9][\.\-a-z0-9]{1,61}[a-z0-9](/[^\x00-\x1F\x7F\{^}%`\]">\[~<#|]*)?"""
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
    """InvokeDataAutomation refuses an output s3Uri whose path holds '{', and one whose path holds
    '}', each with the pattern error and writing nothing, while the same URI with '-' in that one
    character's place writes result.json there.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_data-automation-runtime_OutputConfiguration.html
    """
    bda = ctx.client("bedrock-data-automation-runtime")
    ctrl = ctx.client("bedrock-data-automation")
    s3 = ctx.client("s3")
    # The US cross-Region inference profile BDA publishes for US source Regions.
    profile_arn = (
        f"arn:aws:bedrock:{ctx.region}:{ctx.account}:data-automation-profile/us.data-automation-v1"
    )

    project_arn = ctrl.create_data_automation_project(
        projectName=ctx.unique_name("sim2real-bda-brace-").replace("_", "-")[:100],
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

    bucket = ctx.unique_name("sim2real-bda-brace-").replace("_", "-").lower()[:63]
    create = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drain_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="source/checker.png", Body=_checker_png(48))

    def invoke(output_uri: str):
        return bda.invoke_data_automation(
            inputConfiguration={"s3Uri": f"s3://{bucket}/source/checker.png"},
            dataAutomationProfileArn=profile_arn,
            dataAutomationConfiguration={"dataAutomationProjectArn": project_arn},
            outputConfiguration={"s3Uri": output_uri},
        )

    for brace in ("{", "}"):
        code, message = _refusal(lambda b=brace: invoke(f"s3://{bucket}/run{b}a/out"))
        assert (code, message) == ("ValidationException", _PATTERN_REFUSAL), (
            f"expected the outputConfiguration.s3Uri pattern refusal for {brace!r}, "
            f"got {(code, message)!r}"
        )
        after_refusal = _keys(s3, bucket)
        assert after_refusal == ["source/checker.png"], (
            f"a refused invocation ({brace!r}) must write nothing; bucket holds {after_refusal!r}"
        )

    accepted = invoke(f"s3://{bucket}/run-a/out")
    written_uri = accepted["outputConfiguration"]["s3Uri"]
    assert written_uri.startswith(f"s3://{bucket}/run-a/out/"), (
        f"output location {written_uri!r} is not under the requested prefix"
    )
    run_dir = written_uri[len(f"s3://{bucket}/"):]
    written = [k for k in _keys(s3, bucket) if k != "source/checker.png"]
    assert f"{run_dir}/result.json" in written, (
        f"expected {run_dir + '/result.json'!r} among the written objects, got {written!r}"
    )
    assert all(k.startswith("run-a/out/") for k in written), (
        f"every written object must sit under the accepted prefix, got {written!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
