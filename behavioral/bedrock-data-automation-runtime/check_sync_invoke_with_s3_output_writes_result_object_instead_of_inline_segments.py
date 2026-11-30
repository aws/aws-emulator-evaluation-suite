"""sync-invoke-with-s3-output-writes-result-object-instead-of-inline-segments."""
from __future__ import annotations

import json
import struct
import time
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sync-invoke-with-s3-output-writes-result-object-instead-of-inline-segments"
GROUP = "data-plane"
SERVICES = ["bedrock-data-automation-runtime"]

_WIDTH = 37
_HEIGHT = 23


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


def _striped_png(width: int, height: int) -> bytes:
    """An RGB PNG of the given size with alternating green and grey rows."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(kind + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)

    rows = []
    for y in range(height):
        pixel = bytes((40, 170, 60)) if y % 2 else bytes((128, 128, 128))
        rows.append(b"\x00" + pixel * width)
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(b"".join(rows)))
        + chunk(b"IEND", b"")
    )


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _wait_project_ready(ctrl, project_arn: str, ctx) -> None:
    deadline = time.monotonic() + min(240.0, max(30.0, ctx.time_left() - 90.0))
    while True:
        status = ctrl.get_data_automation_project(projectArn=project_arn)["project"]["status"]
        if status != "IN_PROGRESS":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"project still IN_PROGRESS at the deadline: {status!r}")
        time.sleep(2)
    assert status == "COMPLETED", f"project ended in {status!r}, expected COMPLETED"


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """InvokeDataAutomation given an S3 outputConfiguration answers without inline segments and
    writes result.json under the requested prefix, naming the source object and its dimensions as
    the inline answer for the same image does.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/bda-using-api.html
    """
    bda = ctx.client("bedrock-data-automation-runtime")
    ctrl = ctx.client("bedrock-data-automation")
    s3 = ctx.client("s3")
    # The cross-Region inference profile AWS publishes for US source Regions.
    profile_arn = (
        f"arn:aws:bedrock:{ctx.region}:{ctx.account}:data-automation-profile/us.data-automation-v1"
    )

    project_name = ctx.unique_name("sim2real-bda-s3out-").replace("_", "-")[:100]
    project_arn = ctrl.create_data_automation_project(
        projectName=project_name,
        projectStage="LIVE",
        projectType="SYNC",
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
            lambda: ctrl.delete_data_automation_project(projectArn=project_arn),
            "ResourceNotFoundException",
        )
    )
    _wait_project_ready(ctrl, project_arn, ctx)

    bucket = ctx.unique_name("sim2real-bda-s3out-").replace("_", "-").lower()[:63]
    create_args = {"Bucket": bucket}
    # S3 refuses a LocationConstraint that names us-east-1, its default Region.
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))

    image = _striped_png(_WIDTH, _HEIGHT)
    s3.put_object(Bucket=bucket, Key="input/stripes.png", Body=image)
    requested_prefix = f"s3://{bucket}/results"

    to_s3 = bda.invoke_data_automation(
        inputConfiguration={"s3Uri": f"s3://{bucket}/input/stripes.png"},
        dataAutomationProfileArn=profile_arn,
        dataAutomationConfiguration={"dataAutomationProjectArn": project_arn},
        outputConfiguration={"s3Uri": requested_prefix},
    )
    assert to_s3["semanticModality"] == "IMAGE", (
        f"expected semanticModality IMAGE, got {to_s3['semanticModality']!r}"
    )
    assert not to_s3.get("outputSegments"), (
        f"an S3 outputConfiguration must replace inline segments, got {to_s3.get('outputSegments')!r}"
    )
    written_uri = to_s3["outputConfiguration"]["s3Uri"]
    assert written_uri.startswith(f"{requested_prefix}/"), (
        f"output location {written_uri!r} is not under the requested prefix {requested_prefix!r}"
    )
    run_segment = written_uri[len(requested_prefix) + 1:]
    assert run_segment and "/" not in run_segment, (
        f"expected one path segment naming the run after the prefix, got {run_segment!r}"
    )

    result_key = f"results/{run_segment}/result.json"
    listed = s3.list_objects_v2(Bucket=bucket, Prefix=f"results/{run_segment}/")
    keys = sorted(item["Key"] for item in listed.get("Contents", []))
    assert result_key in keys, f"expected {result_key!r} among the written objects, got {keys!r}"

    written = json.loads(s3.get_object(Bucket=bucket, Key=result_key)["Body"].read())
    assert written["semanticModality"] == "IMAGE", (
        f"result.json reports semanticModality {written['semanticModality']!r}, expected IMAGE"
    )
    assert len(written["outputSegments"]) == 1, (
        f"expected one segment in result.json, got {len(written['outputSegments'])}"
    )
    meta = json.loads(written["outputSegments"][0]["standardOutput"])["metadata"]
    observed = (
        meta["semantic_modality"],
        meta["image_width_pixels"],
        meta["image_height_pixels"],
        meta["image_encoding"],
    )
    assert observed == ("IMAGE", _WIDTH, _HEIGHT, "png"), (
        f"result.json metadata {observed!r} does not describe the {_WIDTH}x{_HEIGHT} PNG input"
    )
    source = (meta["s3_bucket"], meta["s3_key"])
    assert source == (bucket, "input/stripes.png"), (
        f"result.json names source {source!r}, expected the check's own input object"
    )

    inline = bda.invoke_data_automation(
        inputConfiguration={"bytes": image},
        dataAutomationProfileArn=profile_arn,
        dataAutomationConfiguration={"dataAutomationProjectArn": project_arn},
    )
    segments = inline["outputSegments"]
    assert len(segments) == 1, f"expected one inline segment for one image, got {len(segments)}"
    inline_meta = json.loads(segments[0]["standardOutput"])["metadata"]
    inline_observed = (
        inline_meta["semantic_modality"],
        inline_meta["image_width_pixels"],
        inline_meta["image_height_pixels"],
        inline_meta["image_encoding"],
    )
    assert inline_observed == observed, (
        f"inline metadata {inline_observed!r} differs from the S3 result metadata {observed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
