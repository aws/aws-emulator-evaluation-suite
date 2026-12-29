"""invoke-async-unknown-project-arn-refused-as-access-denied."""
from __future__ import annotations

import re
import struct
import time
import uuid
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-async-unknown-project-arn-refused-as-access-denied"
GROUP = "error-semantics"
SERVICES = ["bedrock-data-automation-runtime"]

_UNKNOWN_PROJECT_MESSAGE = (
    "Data automation project does not exist, please verify the ARN and try again."
)
_PENDING = ("Created", "InProgress")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_cap(ctx, cap_s: float, reserve_s: float) -> float:
    """A poll deadline of cap_s, shortened so reserve_s of the run budget stays for teardown."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - reserve_s))


def _refusal(fn):
    """(code, message, HTTP status) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the invocation to be refused, it was accepted: {answer!r}")


def _stripes_png(side: int) -> bytes:
    """An RGB PNG of alternating horizontal bands, large enough for image analysis to accept."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    rows = bytearray()
    for y in range(side):
        shade = bytes((240, 240, 240)) if (y // 6) % 2 else bytes((15, 40, 160))
        rows += b"\x00" + shade * side
    header = struct.pack(">IIBBBBB", side, side, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(bytes(rows)))
        + chunk(b"IEND", b"")
    )


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _keys_under(s3, bucket: str, prefix: str) -> list:
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys += [item["Key"] for item in page.get("Contents", [])]
    return keys


def _settled_project(ctrl, arn: str, budget_s: float) -> str:
    """The project's status once it leaves IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        status = ctrl.get_data_automation_project(projectArn=arn)["project"]["status"]
        if status != "IN_PROGRESS":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"project still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _finished_job(bda, invocation_arn: str, budget_s: float) -> dict:
    """GetDataAutomationStatus once the job leaves Created/InProgress."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = bda.get_data_automation_status(invocationArn=invocation_arn)
        if answer["status"] not in _PENDING:
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {answer['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """InvokeDataAutomationAsync naming a well-formed unknown project ARN is refused with
    AccessDeniedException (HTTP 400) and writes nothing under its output prefix, while the same
    request naming the caller's own project runs to Success and writes under its prefix.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/bda-using-api.html
    """
    bda = ctx.client("bedrock-data-automation-runtime")
    ctrl = ctx.client("bedrock-data-automation")
    s3 = ctx.client("s3")
    profile_arn = (
        f"arn:aws:bedrock:{ctx.region}:{ctx.account}:data-automation-profile/us.data-automation-v1"
    )

    bucket = ctx.unique_name("sim2real-bda-ghost-").replace("_", "-").lower()[:63]
    bucket_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        bucket_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**bucket_args)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(
        Bucket=bucket, Key="source/bands.png", Body=_stripes_png(96), ContentType="image/png"
    )
    source_uri = f"s3://{bucket}/source/bands.png"

    project_name = ctx.unique_name("sim2real-bda-ghost-").replace("_", "-")[:100]
    project_arn = ctrl.create_data_automation_project(
        projectName=project_name,
        projectStage="LIVE",
        projectType="ASYNC",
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
            lambda a=project_arn: ctrl.delete_data_automation_project(projectArn=a),
            "ResourceNotFoundException",
        )
    )
    project_pattern = (
        rf"arn:aws:bedrock:{re.escape(ctx.region)}:{ctx.account}"
        r":data-automation-project/[a-zA-Z0-9-]{12,36}"
    )
    assert re.fullmatch(project_pattern, project_arn), (
        f"the created project's ARN has an unexpected form: {project_arn!r}"
    )
    settled = _settled_project(ctrl, project_arn, _wait_cap(ctx, 120.0, 200.0))
    assert settled == "COMPLETED", f"own project settled as {settled!r}, expected 'COMPLETED'"

    # Same account and Region as the real project, an id no project was ever given.
    unknown_arn = (
        f"arn:aws:bedrock:{ctx.region}:{ctx.account}:data-automation-project/{uuid.uuid4().hex[:20]}"
    )
    assert unknown_arn != project_arn

    def submit(target_arn: str, prefix: str):
        return bda.invoke_data_automation_async(
            inputConfiguration={"s3Uri": source_uri},
            outputConfiguration={"s3Uri": f"s3://{bucket}/{prefix}/"},
            dataAutomationProfileArn=profile_arn,
            dataAutomationConfiguration={"dataAutomationProjectArn": target_arn, "stage": "LIVE"},
        )

    refused = _refusal(lambda: submit(unknown_arn, "unknown"))
    assert refused == ("AccessDeniedException", _UNKNOWN_PROJECT_MESSAGE, 400), (
        f"an unknown project ARN answered {refused!r}"
    )

    invocation_arn = submit(project_arn, "known")["invocationArn"]
    ctx.on_cleanup(lambda a=invocation_arn: _finished_job(bda, a, 240.0))
    invocation_pattern = (
        rf"arn:aws:bedrock:{re.escape(ctx.region)}:{ctx.account}"
        r":data-automation-invocation/[a-zA-Z0-9_-]+"
    )
    assert re.fullmatch(invocation_pattern, invocation_arn), (
        f"the accepted request returned an invocationArn of unexpected form: {invocation_arn!r}"
    )
    finished = _finished_job(bda, invocation_arn, _wait_cap(ctx, 240.0, 60.0))
    assert finished["status"] == "Success", (
        f"the job on the caller's own project ended {finished['status']!r} "
        f"({finished.get('errorType')!r}: {finished.get('errorMessage')!r})"
    )
    reported = finished["outputConfiguration"]["s3Uri"]
    assert reported.startswith(f"s3://{bucket}/known/"), (
        f"the finished job reports results at {reported!r}, outside its requested prefix"
    )
    written = _keys_under(s3, bucket, "known/")
    assert written, "the finished job wrote no object under its requested output prefix"

    # Read once the accepted job has finished writing: the refused request left nothing behind.
    stray = _keys_under(s3, bucket, "unknown/")
    assert stray == [], f"the refused request left objects under its output prefix: {stray!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
