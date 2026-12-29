"""invoke-async-creation-tags-beyond-fifty-rejected."""
from __future__ import annotations

import re
import struct
import time
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-async-creation-tags-beyond-fifty-rejected"
GROUP = "negative-classes"
SERVICES = ["bedrock-data-automation-runtime"]

_TAG_COUNT_REFUSAL = (
    "1 validation error detected: Value at 'tags' failed to satisfy constraint: "
    "Member must have length less than or equal to 200"
)
_USER_TAG_REFUSAL = "Error processing tags: The resultant tag set must not have more than 50 user tags."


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


def _refusal(call, on_accept):
    """The (code, message) of the ClientError ``call`` raises; a success is handed to
    ``on_accept`` and then raises AssertionError."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    on_accept(accepted)
    raise AssertionError(f"the call succeeded where a refusal was expected: {accepted!r}")


def _tags_of(bda, invocation_arn: str, want: int, ctx) -> list:
    """ListTagsForResource until it returns ``want`` entries or the wait runs out."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(20.0, min(60.0, left - 120.0))
    while True:
        listed = bda.list_tags_for_resource(resourceARN=invocation_arn)["tags"]
        if len(listed) >= want or time.monotonic() > deadline:
            return listed
        time.sleep(2)


def _settle(bda, invocation_arn: str, ctx) -> str:
    """Poll the job until it leaves Created and InProgress; return its terminal status."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(30.0, left - 90.0)
    while True:
        status = bda.get_data_automation_status(invocationArn=invocation_arn)["status"]
        if status not in ("Created", "InProgress"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"invocation still {status!r} when the wait ran out")
        time.sleep(2)


def _keys(s3, bucket: str) -> list:
    listed = s3.list_objects_v2(Bucket=bucket)
    return sorted(item["Key"] for item in listed.get("Contents", []))


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """InvokeDataAutomationAsync refuses 201 creation tags by the list length and 51 by the 50 user-tag
    limit, while 50 are accepted and ListTagsForResource returns exactly those pairs.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_data-automation-runtime_InvokeDataAutomationAsync.html
    """
    bda = ctx.client("bedrock-data-automation-runtime")
    ctrl = ctx.client("bedrock-data-automation")
    s3 = ctx.client("s3")
    # The US cross-Region inference profile BDA publishes for US source Regions.
    profile_arn = (
        f"arn:aws:bedrock:{ctx.region}:{ctx.account}:data-automation-profile/us.data-automation-v1"
    )

    project_arn = ctrl.create_data_automation_project(
        projectName=ctx.unique_name("sim2real-bda-tag50-").replace("_", "-")[:100],
        projectStage="LIVE",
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

    bucket = ctx.unique_name("sim2real-bda-tag50-").replace("_", "-").lower()[:63]
    create = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drain_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="source/checker.png", Body=_checker_png(48))

    def submit(count: int, prefix: str):
        labels = [{"key": f"batch-{i:03d}", "value": f"item-{i:03d}"} for i in range(count)]
        return bda.invoke_data_automation_async(
            inputConfiguration={"s3Uri": f"s3://{bucket}/source/checker.png"},
            outputConfiguration={"s3Uri": f"s3://{bucket}/{prefix}"},
            dataAutomationProfileArn=profile_arn,
            dataAutomationConfiguration={"dataAutomationProjectArn": project_arn},
            tags=labels,
        )

    def adopt(accepted):
        arn = accepted["invocationArn"]
        ctx.on_cleanup(lambda: _settle(bda, arn, ctx))

    code, message = _refusal(lambda: submit(201, "over"), adopt)
    assert (code, message) == ("ValidationException", _TAG_COUNT_REFUSAL), (
        f"expected the tags list-length refusal, got {(code, message)!r}"
    )

    code, message = _refusal(lambda: submit(51, "over-fifty"), adopt)
    assert (code, message) == ("ValidationException", _USER_TAG_REFUSAL), (
        f"expected the 50 user-tag refusal for 51 tags, got {(code, message)!r}"
    )

    invocation_arn = submit(50, "at-limit")["invocationArn"]
    # Runs before the bucket and project teardowns: the job must finish before they go.
    ctx.on_cleanup(lambda arn=invocation_arn: _settle(bda, arn, ctx))
    arn_form = (
        rf"arn:aws[a-z-]*:bedrock:{re.escape(ctx.region)}:{ctx.account}"
        r":data-automation-invocation/[a-zA-Z0-9-_]+"
    )
    assert re.fullmatch(arn_form, invocation_arn), f"invocationArn has an unexpected form: {invocation_arn!r}"

    listed = _tags_of(bda, invocation_arn, 50, ctx)
    expected = {f"batch-{i:03d}": f"item-{i:03d}" for i in range(50)}
    got = {t["key"]: t["value"] for t in listed}
    assert len(listed) == 50 and got == expected, (
        f"expected the 50 creation tags back, got {len(listed)} entries; "
        f"missing {sorted(set(expected) - set(got))[:5]!r}, extra {sorted(set(got) - set(expected))[:5]!r}"
    )

    final = _settle(bda, invocation_arn, ctx)
    assert final == "Success", f"the accepted invocation ended {final!r}, expected Success"
    written = [k for k in _keys(s3, bucket) if k != "source/checker.png"]
    assert written and all(k.startswith("at-limit/") for k in written), (
        f"only the accepted invocation may write output, got {written!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
