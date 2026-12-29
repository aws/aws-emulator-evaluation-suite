"""create-dataset-from-an-s3-manifest-lists-each-line-and-counts-each-label."""
from __future__ import annotations

import json
import re
import struct
import time
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-dataset-from-an-s3-manifest-lists-each-line-and-counts-each-label"
GROUP = "dataset-import"
SERVICES = ["rekognition", "s3"]

_SIDE = 96
# Each picture: (object key, label it is filed under, RGB of its filled disc).
_PICTURES = (
    ("pictures/teal-disc.png", "disc", (20, 160, 150)),
    ("pictures/amber-disc.png", "disc", (230, 150, 20)),
    ("pictures/violet-band.png", "band", (120, 40, 200)),
)


def _png(rgb: tuple[int, int, int], disc: bool) -> bytes:
    """An RGB PNG on white: a centred filled disc, or a horizontal band across the middle."""
    rows = []
    mid = _SIDE / 2
    for y in range(_SIDE):
        row = bytearray(b"\x00")
        for x in range(_SIDE):
            if disc:
                inside = (x - mid) ** 2 + (y - mid) ** 2 <= (_SIDE * 0.35) ** 2
            else:
                inside = _SIDE * 0.35 <= y <= _SIDE * 0.65
            row += bytes(rgb) if inside else b"\xff\xff\xff"
        rows.append(bytes(row))

    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    header = struct.pack(">IIBBBBB", _SIDE, _SIDE, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
            + chunk(b"IDAT", zlib.compress(b"".join(rows))) + chunk(b"IEND", b""))


def _manifest_line(bucket: str, key: str, label: str) -> str:
    """One image-level classification JSON line in the SageMaker Ground Truth format."""
    return json.dumps({
        "source-ref": f"s3://{bucket}/{key}",
        "shape": 1,
        "shape-metadata": {
            "confidence": 1,
            "class-name": label,
            "human-annotated": "yes",
            "creation-date": "2026-01-01T00:00:00.000",
            "type": "groundtruth/image-classification",
            "job-name": "shapes",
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


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _poll(read, done, what: str, ctx, cap_s: float = 300.0):
    """Read until ``done(value)``; raise naming the last value when the deadline passes."""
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


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _dataset_or_none(rek, arn: str):
    try:
        return rek.describe_dataset(DatasetArn=arn)["DatasetDescription"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _delete_dataset(rek, arn: str, ctx) -> None:
    rek.delete_dataset(DatasetArn=arn)
    _poll(lambda: _dataset_or_none(rek, arn), lambda d: d is None, "dataset deletion", ctx, 180.0)


def _project_or_none(rek, name: str):
    found = rek.describe_projects(ProjectNames=[name])["ProjectDescriptions"]
    return found[0] if found else None


def _delete_project(rek, arn: str, name: str, ctx) -> None:
    rek.delete_project(ProjectArn=arn)
    _poll(lambda: _project_or_none(rek, name), lambda p: p is None, "project deletion", ctx, 180.0)


def _entries(rek, arn: str, **filters) -> list[dict]:
    """Every JSON line ListDatasetEntries returns under ``filters``, parsed, across pages."""
    lines, token = [], None
    while True:
        kwargs = dict(filters, DatasetArn=arn, MaxResults=100)
        if token:
            kwargs["NextToken"] = token
        page = rek.list_dataset_entries(**kwargs)
        lines.extend(json.loads(e) for e in page["DatasetEntries"])
        token = page.get("NextToken")
        if not token:
            return lines


def _labels(rek, arn: str) -> dict[str, int]:
    counts, token = {}, None
    while True:
        kwargs = {"DatasetArn": arn, "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = rek.list_dataset_labels(**kwargs)
        for d in page["DatasetLabelDescriptions"]:
            counts[d["LabelName"]] = d["LabelStats"]["EntryCount"]
        token = page.get("NextToken")
        if not token:
            return counts


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A dataset created from a Ground Truth manifest in S3 holds one entry per JSON line, each
    naming its S3 image, with per-label counts derived from the manifest; filters narrow the entries.

    Reference: https://docs.aws.amazon.com/rekognition/latest/customlabels-dg/md-create-manifest-file-classification.html
    """
    s3 = ctx.client("s3")
    rek = ctx.client("rekognition")
    bucket = ctx.unique_name("sim2real-xsvc-rekds-").lower()
    project = ctx.unique_name("sim2real-xsvc-rekds-")

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # S3 refuses a us-east-1 LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    for key, _label, rgb in _PICTURES:
        s3.put_object(Bucket=bucket, Key=key, Body=_png(rgb, disc="disc" in key),
                      ContentType="image/png")
    manifest_key = "manifests/shapes.manifest"
    body = "\n".join(_manifest_line(bucket, k, label) for k, label, _ in _PICTURES) + "\n"
    s3.put_object(Bucket=bucket, Key=manifest_key, Body=body.encode())

    project_arn = rek.create_project(ProjectName=project, Tags={"sim2real": CHECK})["ProjectArn"]
    ctx.on_cleanup(_teardown(lambda a=project_arn: _delete_project(rek, a, project, ctx),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[a-z-]+:rekognition:{re.escape(ctx.region)}:{ctx.account}:project/"
        rf"{re.escape(project)}/\d+", project_arn), f"CreateProject returned ARN {project_arn!r}"

    dataset_arn = rek.create_dataset(
        ProjectArn=project_arn, DatasetType="TRAIN",
        DatasetSource={"GroundTruthManifest": {"S3Object": {"Bucket": bucket,
                                                            "Name": manifest_key}}},
        Tags={"sim2real": CHECK},
    )["DatasetArn"]
    ctx.on_cleanup(_teardown(lambda a=dataset_arn: _delete_dataset(rek, a, ctx),
                             "ResourceNotFoundException"))
    assert dataset_arn.startswith(project_arn.rsplit("/", 1)[0] + "/dataset/train/"), (
        f"CreateDataset returned ARN {dataset_arn!r}, not a train dataset under {project_arn!r}"
    )

    desc = _poll(lambda: rek.describe_dataset(DatasetArn=dataset_arn)["DatasetDescription"],
                 lambda d: d["Status"] in ("CREATE_COMPLETE", "CREATE_FAILED"),
                 "dataset terminal status", ctx)
    assert desc["Status"] == "CREATE_COMPLETE", f"dataset ended {desc!r}"
    want_labels = {}
    for _key, label, _rgb in _PICTURES:
        want_labels[label] = want_labels.get(label, 0) + 1
    stats = desc["DatasetStats"]
    want_stats = {"TotalEntries": len(_PICTURES), "LabeledEntries": len(_PICTURES),
                  "TotalLabels": len(want_labels), "ErrorEntries": 0}
    assert {k: stats.get(k) for k in want_stats} == want_stats, (
        f"DatasetStats {stats!r}, expected {want_stats!r} from the manifest written"
    )

    entries = _entries(rek, dataset_arn)
    refs = sorted(e.get("source-ref") for e in entries)
    want_refs = sorted(f"s3://{bucket}/{k}" for k, _l, _c in _PICTURES)
    assert refs == want_refs, f"entries name images {refs!r}, expected {want_refs!r}"
    errored = _entries(rek, dataset_arn, HasErrors=True)
    assert errored == [], f"HasErrors=True returned entries {errored!r}"

    labels = _labels(rek, dataset_arn)
    assert labels == want_labels, f"ListDatasetLabels counts {labels!r}, expected {want_labels!r}"

    only_band = _entries(rek, dataset_arn, ContainsLabels=["band"])
    band_refs = [e.get("source-ref") for e in only_band]
    assert band_refs == [f"s3://{bucket}/pictures/violet-band.png"], (
        f"ContainsLabels=['band'] returned {band_refs!r}"
    )
    amber = _entries(rek, dataset_arn, SourceRefContains="amber")
    amber_refs = [e.get("source-ref") for e in amber]
    assert amber_refs == [f"s3://{bucket}/pictures/amber-disc.png"], (
        f"SourceRefContains='amber' returned {amber_refs!r}"
    )

    _delete_dataset(rek, dataset_arn, ctx)
    got = _error(lambda: rek.describe_dataset(DatasetArn=dataset_arn))
    want = ("ResourceNotFoundException",
            f"The dataset {dataset_arn} doesn't exist. Check that the dataset exists.")
    assert got == want, f"DescribeDataset after DeleteDataset returned {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
