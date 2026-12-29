"""create-dataset-naming-an-unwritten-manifest-key-rejected-invalid-parameter."""
from __future__ import annotations

import json
import re
import struct
import time
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-dataset-naming-an-unwritten-manifest-key-rejected-invalid-parameter"
GROUP = "dataset-import"
SERVICES = ["rekognition", "s3"]

_EDGE = 80
_IMAGES = (("frames/north.png", (200, 30, 30)), ("frames/south.png", (30, 30, 200)))
_MANIFEST_KEY = "lists/frames.manifest"


def _solid_png(rgb: tuple[int, int, int]) -> bytes:
    """An RGB PNG whose upper half is ``rgb`` and lower half is grey."""
    raw = b"".join(
        b"\x00" + (bytes(rgb) if y < _EDGE // 2 else b"\x80\x80\x80") * _EDGE
        for y in range(_EDGE)
    )

    def part(tag: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data)))

    ihdr = struct.pack(">IIBBBBB", _EDGE, _EDGE, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + part(b"IHDR", ihdr) + part(b"IDAT", zlib.compress(raw))
            + part(b"IEND", b""))


def _line(bucket: str, key: str) -> str:
    """A classification JSON line filing ``key`` under the label ``frame``."""
    return json.dumps({
        "source-ref": f"s3://{bucket}/{key}",
        "kind": 0,
        "kind-metadata": {
            "class-name": "frame",
            "confidence": 1,
            "type": "groundtruth/image-classification",
            "human-annotated": "yes",
            "creation-date": "2026-02-01T12:00:00.000",
            "job-name": "frames",
        },
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(read, done, what: str, ctx, cap_s: float = 300.0):
    """Read until ``done(value)``, bounded by the check's remaining time; raise on timeout."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {cap:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _project(rek, name: str):
    found = rek.describe_projects(ProjectNames=[name])["ProjectDescriptions"]
    return found[0] if found else None


def _remove_project(rek, arn: str, name: str, ctx) -> None:
    """Delete every dataset the project holds, then the project, waiting for each to go."""
    current = _project(rek, name)
    for ds in (current or {}).get("Datasets", []):
        try:
            rek.delete_dataset(DatasetArn=ds["DatasetArn"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _wait(lambda: _project(rek, name), lambda p: p is None or not p.get("Datasets"),
          "dataset deletion", ctx, 180.0)
    rek.delete_project(ProjectArn=arn)
    _wait(lambda: _project(rek, name), lambda p: p is None, "project deletion", ctx, 180.0)


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch})
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateDataset naming a manifest key absent from the caller's own bucket is refused with
    InvalidParameterException and creates no dataset; once the manifest is written the same call
    imports one entry per line.
    """
    s3 = ctx.client("s3")
    rek = ctx.client("rekognition")
    bucket = ctx.unique_name("sim2real-xsvc-rekmf-").lower()
    name = ctx.unique_name("sim2real-xsvc-rekmf-")

    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # S3 refuses a us-east-1 LocationConstraint
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    for key, rgb in _IMAGES:
        s3.put_object(Bucket=bucket, Key=key, Body=_solid_png(rgb), ContentType="image/png")

    arn = rek.create_project(ProjectName=name, Tags={"sim2real": CHECK})["ProjectArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _remove_project(rek, a, name, ctx),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[a-z-]+:rekognition:{re.escape(ctx.region)}:{ctx.account}:project/"
        rf"{re.escape(name)}/\d+", arn), f"CreateProject returned ARN {arn!r}"

    def create():
        return rek.create_dataset(
            ProjectArn=arn, DatasetType="TRAIN",
            DatasetSource={"GroundTruthManifest": {"S3Object": {"Bucket": bucket,
                                                                "Name": _MANIFEST_KEY}}},
            Tags={"sim2real": CHECK},
        )

    got = _refusal(create)
    want = ("InvalidParameterException",
            f"Unable to get {bucket}/{_MANIFEST_KEY} object from S3. Check object key, region "
            "and/or access permissions.")
    assert got == want, f"CreateDataset on an unwritten manifest key returned {got!r}, want {want!r}"

    head = _refusal(lambda: s3.head_object(Bucket=bucket, Key=_MANIFEST_KEY))
    assert head[0] == "404", f"HeadObject on the manifest key answered {head!r}, expected 404"
    after = _project(rek, name)
    assert after is not None and after.get("Datasets", []) == [], (
        f"the refused CreateDataset left the project reading {after!r}"
    )

    body = "\n".join(_line(bucket, k) for k, _rgb in _IMAGES) + "\n"
    s3.put_object(Bucket=bucket, Key=_MANIFEST_KEY, Body=body.encode())
    dataset_arn = create()["DatasetArn"]
    assert dataset_arn.startswith(arn.rsplit("/", 1)[0] + "/dataset/train/"), (
        f"CreateDataset returned ARN {dataset_arn!r}"
    )
    desc = _wait(lambda: rek.describe_dataset(DatasetArn=dataset_arn)["DatasetDescription"],
                 lambda d: d["Status"] in ("CREATE_COMPLETE", "CREATE_FAILED"),
                 "dataset terminal status", ctx)
    assert desc["Status"] == "CREATE_COMPLETE", f"dataset ended {desc!r}"
    total = desc["DatasetStats"]["TotalEntries"]
    assert total == len(_IMAGES), f"TotalEntries {total!r}, expected {len(_IMAGES)}"
    listed = _wait(lambda: _project(rek, name), lambda p: bool(p and p.get("Datasets")),
                   "dataset listed on the project", ctx, 60.0)
    arns = [d["DatasetArn"] for d in listed["Datasets"]]
    assert arns == [dataset_arn], f"the project lists datasets {arns!r}, expected [{dataset_arn!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
