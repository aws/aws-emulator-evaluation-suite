"""invoke-rejects-project-of-the-other-invocation-type."""
from __future__ import annotations

import struct
import time
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-rejects-project-of-the-other-invocation-type"
GROUP = "data-plane"
SERVICES = ["bedrock-data-automation-runtime"]

_RUNNING = ("Created", "InProgress")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; an unexpected success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _checker_png(side: int) -> bytes:
    """A square RGB PNG with a two-colour checkerboard."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(kind + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)

    dark, light = bytes((20, 20, 90)), bytes((230, 210, 40))
    rows = b"".join(
        b"\x00" + b"".join(dark if (x // 8 + y // 8) % 2 else light for x in range(side))
        for y in range(side)
    )
    header = struct.pack(">IIBBBBB", side, side, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(rows))
        + chunk(b"IEND", b"")
    )


def _make_project(ctx, ctrl, project_type: str) -> str:
    name = ctx.unique_name(f"sim2real-bda-{project_type.lower()}-").replace("_", "-")[:100]
    arn = ctrl.create_data_automation_project(
        projectName=name,
        projectStage="LIVE",
        projectType=project_type,
        standardOutputConfiguration={
            "image": {
                "extraction": {
                    "category": {"state": "ENABLED", "types": ["TEXT_DETECTION"]},
                    "boundingBox": {"state": "DISABLED"},
                },
                "generativeField": {"state": "DISABLED"},
            }
        },
        tags=[{"key": "sim2real", "value": CHECK}],
    )["projectArn"]
    ctx.on_cleanup(
        _teardown(
            lambda a=arn: ctrl.delete_data_automation_project(projectArn=a),
            "ResourceNotFoundException",
        )
    )
    return arn


def _project_ready(ctrl, arn: str, deadline: float) -> dict:
    while True:
        project = ctrl.get_data_automation_project(projectArn=arn)["project"]
        if project["status"] != "IN_PROGRESS":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"project still IN_PROGRESS at the deadline: {project['status']!r}")
        time.sleep(2)
    assert project["status"] == "COMPLETED", f"project ended in {project['status']!r}"
    return project


def _job_finished(bda, invocation_arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        status = bda.get_data_automation_status(invocationArn=invocation_arn)
        if status["status"] not in _RUNNING:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"invocation still {status['status']!r} at the deadline")
        time.sleep(2)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """InvokeDataAutomation refuses an ASYNC project and InvokeDataAutomationAsync refuses a SYNC
    project with ValidationException, while each API accepts the same request on its own type.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/bda-using-api.html
    """
    bda = ctx.client("bedrock-data-automation-runtime")
    ctrl = ctx.client("bedrock-data-automation")
    s3 = ctx.client("s3")
    # The cross-Region inference profile AWS publishes for US source Regions.
    profile_arn = (
        f"arn:aws:bedrock:{ctx.region}:{ctx.account}:data-automation-profile/us.data-automation-v1"
    )

    bucket = ctx.unique_name("sim2real-bda-ptype-").replace("_", "-").lower()[:63]
    create_args = {"Bucket": bucket}
    # S3 refuses a LocationConstraint that names us-east-1, its default Region.
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    image = _checker_png(64)
    s3.put_object(Bucket=bucket, Key="input/checker.png", Body=image)

    sync_arn = _make_project(ctx, ctrl, "SYNC")
    async_arn = _make_project(ctx, ctrl, "ASYNC")
    deadline = time.monotonic() + min(240.0, max(30.0, ctx.time_left() - 200.0))
    _project_ready(ctrl, sync_arn, deadline)
    _project_ready(ctrl, async_arn, deadline)

    def sync_call(project_arn):
        return bda.invoke_data_automation(
            inputConfiguration={"bytes": image},
            dataAutomationProfileArn=profile_arn,
            dataAutomationConfiguration={"dataAutomationProjectArn": project_arn},
        )

    def async_call(project_arn, prefix):
        return bda.invoke_data_automation_async(
            inputConfiguration={"s3Uri": f"s3://{bucket}/input/checker.png"},
            outputConfiguration={"s3Uri": f"s3://{bucket}/{prefix}"},
            dataAutomationProfileArn=profile_arn,
            dataAutomationConfiguration={"dataAutomationProjectArn": project_arn},
        )

    accepted = sync_call(sync_arn)
    assert accepted["semanticModality"] == "IMAGE", (
        f"the sync call on a SYNC project should report IMAGE, got {accepted['semanticModality']!r}"
    )
    sync_refusal = _refusal(lambda: sync_call(async_arn))
    assert sync_refusal == (
        "ValidationException",
        "Sync API only supports SYNC project type",
    ), f"the sync call on an ASYNC project answered {sync_refusal!r}"

    async_refusal = _refusal(lambda: async_call(sync_arn, "refused"))
    assert async_refusal == (
        "ValidationException",
        "Async API only supports ASYNC project type",
    ), f"the async call on a SYNC project answered {async_refusal!r}"
    stray = s3.list_objects_v2(Bucket=bucket, Prefix="refused").get("KeyCount")
    assert stray == 0, f"a refused async call left {stray!r} object(s) under its output prefix"

    invocation_arn = async_call(async_arn, "accepted")["invocationArn"]
    ctx.on_cleanup(lambda: _job_finished(bda, invocation_arn, 300.0))
    finished = _job_finished(bda, invocation_arn, max(30.0, ctx.time_left() - 120.0))
    assert finished["status"] == "Success", (
        f"the async call on an ASYNC project should end in Success, got {finished['status']!r}"
    )
    reported = finished["outputConfiguration"]["s3Uri"]
    assert reported.startswith(f"s3://{bucket}/accepted"), (
        f"the accepted invocation reports {reported!r}, outside its requested prefix"
    )

    for arn, expected in ((sync_arn, "SYNC"), (async_arn, "ASYNC")):
        kind = ctrl.get_data_automation_project(projectArn=arn)["project"]["projectType"]
        assert kind == expected, f"project type changed to {kind!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
