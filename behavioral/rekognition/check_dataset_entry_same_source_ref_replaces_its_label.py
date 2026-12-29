"""dataset-entry-same-source-ref-replaces-its-label."""
from __future__ import annotations

import json
import struct
import time
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dataset-entry-same-source-ref-replaces-its-label"
GROUP = "dataset"
SERVICES = ["rekognition"]


def _png(rgb: tuple[int, int, int], side: int = 96) -> bytes:
    """A solid-colour RGB PNG of ``side`` x ``side`` pixels, built with zlib alone."""
    row = b"\x00" + bytes(rgb) * side
    raw = row * side

    def chunk(kind: bytes, body: bytes) -> bytes:
        crc = zlib.crc32(kind + body) & 0xFFFFFFFF
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", crc)

    header = struct.pack(">IIBBBBB", side, side, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def _line(uri: str, label: str | None) -> str:
    """One image-level manifest JSON Line; ``label`` None leaves the image unlabeled."""
    entry: dict = {"source-ref": uri}
    if label is not None:
        entry["shade"] = 1
        entry["shade-metadata"] = {
            "confidence": 1,
            "job-name": "labeling-job/shade",
            "class-name": label,
            "human-annotated": "yes",
            "creation-date": "2026-01-15T10:00:00.000",
            "type": "groundtruth/image-classification",
        }
    return json.dumps(entry)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap, left - 90.0))


def _dataset_settles(ctx, rek, arn: str, done: str) -> dict:
    """Poll DescribeDataset until ``done``; a *_FAILED status or the deadline raises."""
    end = _deadline(ctx, 600.0)
    while True:
        desc = rek.describe_dataset(DatasetArn=arn)["DatasetDescription"]
        if desc["Status"] == done:
            return desc
        if desc["Status"].endswith("_FAILED"):
            raise AssertionError(f"dataset reached {desc['Status']!r}: {desc.get('StatusMessage')!r}")
        if time.monotonic() > end:
            raise AssertionError(f"dataset still {desc['Status']!r}, never reached {done!r}")
        time.sleep(2)


def _relabel_lands(ctx, rek, arn: str, label: str, uri: str) -> dict:
    """Poll until the dataset is UPDATE_COMPLETE and ContainsLabels=[label] lists exactly ``uri``;
    returns its DatasetStats, or raises with the last read at the deadline."""
    end = _deadline(ctx, 600.0)
    while True:
        desc = rek.describe_dataset(DatasetArn=arn)["DatasetDescription"]
        if desc["Status"].endswith("_FAILED"):
            raise AssertionError(f"dataset reached {desc['Status']!r}: {desc.get('StatusMessage')!r}")
        hits = None
        if desc["Status"] == "UPDATE_COMPLETE":
            hits = [e["source-ref"] for e in _entries(rek, arn, ContainsLabels=[label])]
        if hits == [uri]:
            return desc["DatasetStats"]
        if time.monotonic() > end:
            raise AssertionError(f"dataset {desc['Status']!r}; ContainsLabels=[{label!r}] still returned {hits!r}")
        time.sleep(2)


def _drop_dataset(rek, arn: str) -> None:
    """Delete a dataset and wait until DescribeDataset no longer finds it."""
    rek.delete_dataset(DatasetArn=arn)
    for _ in range(60):
        try:
            rek.describe_dataset(DatasetArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("dataset still described two minutes after DeleteDataset")


def _drop_project(rek, arn: str, name: str) -> None:
    """Delete a project and wait until DescribeProjects no longer lists it."""
    rek.delete_project(ProjectArn=arn)
    for _ in range(60):
        if not rek.describe_projects(ProjectNames=[name])["ProjectDescriptions"]:
            return
        time.sleep(2)
    raise AssertionError("project still listed two minutes after DeleteProject")


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _entries(rek, arn: str, **filters) -> list[dict]:
    out, token = [], None
    while True:
        page = rek.list_dataset_entries(DatasetArn=arn, **filters, **({"NextToken": token} if token else {}))
        out.extend(json.loads(e) for e in page["DatasetEntries"])
        token = page.get("NextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A second UpdateDatasetEntries line with an existing source-ref replaces that entry in place:
    the entry count stays the same, the stored line carries the new class name and the old one filters to nothing.
    """
    rek = ctx.client("rekognition")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-rekds-").lower()
    cfg = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **cfg)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    keys = {"olive.png": (110, 120, 40), "teal.png": (20, 130, 130)}
    for key, rgb in keys.items():
        s3.put_object(Bucket=bucket, Key=f"pics/{key}", Body=_png(rgb), ContentType="image/png")
    olive, teal = (f"s3://{bucket}/pics/{k}" for k in keys)

    project = ctx.unique_name("sim2real-rekds-")
    project_arn = rek.create_project(ProjectName=project, Tags={"sim2real": CHECK})["ProjectArn"]
    ctx.on_cleanup(_teardown(lambda a=project_arn, n=project: _drop_project(rek, a, n),
                             "ResourceNotFoundException"))

    dataset_arn = rek.create_dataset(ProjectArn=project_arn, DatasetType="TRAIN",
                                     Tags={"sim2real": CHECK})["DatasetArn"]
    ctx.on_cleanup(_teardown(lambda a=dataset_arn: _drop_dataset(rek, a), "ResourceNotFoundException"))
    _dataset_settles(ctx, rek, dataset_arn, "CREATE_COMPLETE")

    first = "\n".join([_line(olive, "meadow"), _line(teal, "lagoon")])
    rek.update_dataset_entries(DatasetArn=dataset_arn, Changes={"GroundTruth": first.encode()})
    before = _dataset_settles(ctx, rek, dataset_arn, "UPDATE_COMPLETE")["DatasetStats"]
    assert (before["TotalEntries"], before["LabeledEntries"]) == (2, 2), f"stats after two lines: {before!r}"
    meadow = [e["source-ref"] for e in _entries(rek, dataset_arn, ContainsLabels=["meadow"])]
    assert meadow == [olive], f"ContainsLabels=['meadow'] before the relabel returned {meadow!r}"

    rek.update_dataset_entries(DatasetArn=dataset_arn,
                               Changes={"GroundTruth": _line(olive, "orchard").encode()})
    after = _relabel_lands(ctx, rek, dataset_arn, "orchard", olive)
    assert (after["TotalEntries"], after["LabeledEntries"]) == (2, 2), (
        f"relabelling an existing source-ref changed the entry counts to {after!r}"
    )

    stored = _entries(rek, dataset_arn, SourceRefContains="pics/olive.png")
    assert [e["source-ref"] for e in stored] == [olive], f"lines for the relabelled image: {stored!r}"
    assert stored[0]["shade-metadata"]["class-name"] == "orchard", (
        f"the relabelled line kept class name {stored[0]['shade-metadata']['class-name']!r}"
    )

    gone = _entries(rek, dataset_arn, ContainsLabels=["meadow"])
    assert gone == [], f"the replaced class name still matches entries: {gone!r}"
    orchard = [e["source-ref"] for e in _entries(rek, dataset_arn, ContainsLabels=["orchard"])]
    assert orchard == [olive], f"ContainsLabels=['orchard'] returned {orchard!r}"
    untouched = _entries(rek, dataset_arn, SourceRefContains="pics/teal.png")
    assert [e["shade-metadata"]["class-name"] for e in untouched] == ["lagoon"], (
        f"the other image's line changed: {untouched!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
