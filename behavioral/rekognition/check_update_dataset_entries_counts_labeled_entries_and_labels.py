"""update-dataset-entries-counts-labeled-entries-and-labels."""
from __future__ import annotations

import json
import struct
import time
import zlib
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-dataset-entries-counts-labeled-entries-and-labels"
GROUP = "datasets"
SERVICES = ["rekognition"]


def _png(rgb: tuple[int, int, int], side: int = 64) -> bytes:
    """A solid-colour RGB PNG of ``side`` x ``side`` pixels, built with zlib alone."""
    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    row = b"\x00" + bytes(rgb) * side
    header = struct.pack(">IIBBBBB", side, side, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
            + chunk(b"IDAT", zlib.compress(row * side)) + chunk(b"IEND", b""))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _until(read, done, what: str, budget_s: float):
    """Poll ``read()`` every 2 s until ``done(value)``; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _gone(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _empty_bucket_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _delete_dataset(rek, arn: str) -> None:
    rek.delete_dataset(DatasetArn=arn)
    _until(lambda: _gone(lambda: rek.describe_dataset(DatasetArn=arn)), bool,
           "dataset deletion", 15)


def _delete_project(rek, arn: str, name: str) -> None:
    rek.delete_project(ProjectArn=arn)
    _until(lambda: rek.describe_projects(ProjectNames=[name])["ProjectDescriptions"],
           lambda found: found == [], "project deletion", 20)


def _line(bucket: str, key: str, label: str | None, stamp: str) -> str:
    """One image-level classification JSON Line; ``label`` None leaves the image unlabeled."""
    entry: dict = {"source-ref": f"s3://{bucket}/{key}"}
    if label is not None:
        entry["colour"] = 1
        entry["colour-metadata"] = {
            "confidence": 1, "job-name": "labeling-job/colour", "class-name": label,
            "human-annotated": "yes", "creation-date": stamp,
            "type": "groundtruth/image-classification",
        }
    return json.dumps(entry)


def _assert_arn(arn: str, prefix: str, what: str) -> None:
    """Assert ``arn`` is ``prefix`` followed by the numeric creation stamp AWS appends."""
    stamp = arn[len(prefix):] if arn.startswith(prefix) else ""
    assert stamp.isdigit(), f"{what} returned ARN {arn!r}; expected {prefix}<digits>"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Entries added with UpdateDatasetEntries are counted per entry and per label: the dataset's
    stats and ListDatasetLabels report the labeled, unlabeled and per-label image counts sent.

    Reference: https://docs.aws.amazon.com/rekognition/latest/APIReference/API_UpdateDatasetEntries.html
    """
    rek = ctx.client("rekognition")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rekds-").lower()
    project = ctx.unique_name("sim2real-rekds-")

    s3.create_bucket(Bucket=bucket, **({} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}))
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})

    images = {"red-1.png": ((200, 30, 30), "red"), "red-2.png": ((230, 60, 40), "red"),
              "blue-1.png": ((20, 40, 210), "blue"), "plain-1.png": ((120, 120, 120), None)}
    for key, (rgb, _) in images.items():
        s3.put_object(Bucket=bucket, Key=key, Body=_png(rgb), ContentType="image/png")

    project_arn = rek.create_project(ProjectName=project, Tags={"sim2real": project})["ProjectArn"]
    ctx.on_cleanup(_teardown(lambda a=project_arn, n=project: _delete_project(rek, a, n),
                             "ResourceNotFoundException"))
    owner = f"arn:aws:rekognition:{ctx.region}:{ctx.account}:project/{project}/"
    _assert_arn(project_arn, owner, "CreateProject")

    dataset_arn = rek.create_dataset(ProjectArn=project_arn, DatasetType="TRAIN")["DatasetArn"]
    ctx.on_cleanup(_teardown(lambda a=dataset_arn: _delete_dataset(rek, a),
                             "ResourceNotFoundException"))
    _assert_arn(dataset_arn, owner + "dataset/train/", "CreateDataset(TRAIN)")
    created = _until(lambda: rek.describe_dataset(DatasetArn=dataset_arn)["DatasetDescription"],
                     lambda d: d["Status"] in ("CREATE_COMPLETE", "CREATE_FAILED"),
                     "dataset creation", 300)
    assert created["Status"] == "CREATE_COMPLETE", f"empty dataset ended {created!r}"

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")
    lines = [_line(bucket, key, label, stamp) for key, (_, label) in images.items()]
    rek.update_dataset_entries(DatasetArn=dataset_arn,
                               Changes={"GroundTruth": "\n".join(lines).encode()})
    updated = _until(lambda: rek.describe_dataset(DatasetArn=dataset_arn)["DatasetDescription"],
                     lambda d: d["Status"] in ("UPDATE_COMPLETE", "UPDATE_FAILED"),
                     "dataset update", 600)
    assert updated["Status"] == "UPDATE_COMPLETE", f"dataset update ended {updated!r}"

    stats = updated["DatasetStats"]
    want = {"TotalEntries": 4, "LabeledEntries": 3, "TotalLabels": 2, "ErrorEntries": 0}
    got = {k: stats.get(k) for k in want}
    assert got == want, f"DatasetStats after adding 3 labeled and 1 unlabeled image: {stats!r}"

    labels = {}
    for page in rek.get_paginator("list_dataset_labels").paginate(DatasetArn=dataset_arn):
        for d in page["DatasetLabelDescriptions"]:
            labels[d["LabelName"]] = d["LabelStats"]["EntryCount"]
    assert labels == {"red": 2, "blue": 1}, f"ListDatasetLabels per-label entry counts: {labels!r}"

    refs = set()
    for page in rek.get_paginator("list_dataset_entries").paginate(DatasetArn=dataset_arn):
        refs.update(json.loads(e)["source-ref"] for e in page["DatasetEntries"])
    sent = {f"s3://{bucket}/{key}" for key in images}
    assert refs == sent, f"ListDatasetEntries source-refs {sorted(refs)!r}, sent {sorted(sent)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
