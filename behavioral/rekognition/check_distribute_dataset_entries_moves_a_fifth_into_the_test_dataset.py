"""distribute-dataset-entries-moves-a-fifth-into-the-test-dataset."""
from __future__ import annotations

import json
import struct
import time
import zlib
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distribute-dataset-entries-moves-a-fifth-into-the-test-dataset"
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """DistributeDatasetEntries moves a fifth of a training dataset's images into the empty test
    dataset: every image ends in exactly one of the two, with its label kept.

    Reference: https://docs.aws.amazon.com/rekognition/latest/APIReference/API_DistributeDatasetEntries.html
    """
    rek = ctx.client("rekognition")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rekds-").lower()
    project = ctx.unique_name("sim2real-rekds-")

    s3.create_bucket(Bucket=bucket, **({} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}))
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})

    images = {}
    for i in range(5):
        images[f"sun-{i}.png"] = ((250, 200 - 20 * i, 10), "sun")
        images[f"sea-{i}.png"] = ((10, 60 + 20 * i, 220), "sea")
    for key, (rgb, _) in images.items():
        s3.put_object(Bucket=bucket, Key=key, Body=_png(rgb), ContentType="image/png")

    project_arn = rek.create_project(ProjectName=project, Tags={"sim2real": project})["ProjectArn"]
    ctx.on_cleanup(_teardown(lambda a=project_arn, n=project: _delete_project(rek, a, n),
                             "ResourceNotFoundException"))
    owner = f"arn:aws:rekognition:{ctx.region}:{ctx.account}:project/{project}/"
    _assert_arn(project_arn, owner, "CreateProject")

    train_arn = rek.create_dataset(ProjectArn=project_arn, DatasetType="TRAIN")["DatasetArn"]
    ctx.on_cleanup(_teardown(lambda a=train_arn: _delete_dataset(rek, a),
                             "ResourceNotFoundException"))
    _assert_arn(train_arn, owner + "dataset/train/", "CreateDataset(TRAIN)")
    created = _until(lambda: rek.describe_dataset(DatasetArn=train_arn)["DatasetDescription"],
                     lambda d: d["Status"] in ("CREATE_COMPLETE", "CREATE_FAILED"),
                     "dataset creation", 300)
    assert created["Status"] == "CREATE_COMPLETE", f"empty TRAIN dataset ended {created!r}"

    test_arn = rek.create_dataset(ProjectArn=project_arn, DatasetType="TEST")["DatasetArn"]
    ctx.on_cleanup(_teardown(lambda a=test_arn: _delete_dataset(rek, a),
                             "ResourceNotFoundException"))
    _assert_arn(test_arn, owner + "dataset/test/", "CreateDataset(TEST)")
    assert test_arn != train_arn, f"TRAIN and TEST datasets share the ARN {test_arn!r}"
    created = _until(lambda: rek.describe_dataset(DatasetArn=test_arn)["DatasetDescription"],
                     lambda d: d["Status"] in ("CREATE_COMPLETE", "CREATE_FAILED"),
                     "dataset creation", 300)
    assert created["Status"] == "CREATE_COMPLETE", f"empty TEST dataset ended {created!r}"

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")
    lines = [_line(bucket, key, label, stamp) for key, (_, label) in images.items()]
    rek.update_dataset_entries(DatasetArn=train_arn,
                               Changes={"GroundTruth": "\n".join(lines).encode()})
    filled = _until(lambda: rek.describe_dataset(DatasetArn=train_arn)["DatasetDescription"],
                    lambda d: d["Status"] in ("UPDATE_COMPLETE", "UPDATE_FAILED"),
                    "training dataset update", 600)
    assert filled["Status"] == "UPDATE_COMPLETE", f"training dataset update ended {filled!r}"

    rek.distribute_dataset_entries(Datasets=[{"Arn": train_arn}, {"Arn": test_arn}])
    final = {}
    for arn in (train_arn, test_arn):
        final[arn] = _until(lambda a=arn: rek.describe_dataset(DatasetArn=a)["DatasetDescription"],
                            lambda d: d["Status"] in ("UPDATE_COMPLETE", "UPDATE_FAILED"),
                            "dataset distribution", 600)
        assert final[arn]["Status"] == "UPDATE_COMPLETE", f"distribution ended {final[arn]!r}"

    def entries(arn: str) -> dict[str, str]:
        found = {}
        for page in rek.get_paginator("list_dataset_entries").paginate(DatasetArn=arn):
            for raw in page["DatasetEntries"]:
                line = json.loads(raw)
                found[line["source-ref"]] = line["colour-metadata"]["class-name"]
        return found

    train, test = entries(train_arn), entries(test_arn)
    sent = {f"s3://{bucket}/{key}": label for key, (_, label) in images.items()}
    assert len(test) == len(sent) // 5, (
        f"{len(test)} of {len(sent)} images moved to the test dataset: {sorted(test)!r}"
    )
    assert not set(train) & set(test), f"images in both datasets: {sorted(set(train) & set(test))!r}"
    assert {**train, **test} == sent, (
        f"images and labels across both datasets {sorted({**train, **test}.items())!r} "
        f"differ from those added {sorted(sent.items())!r}"
    )
    counts = {arn: final[arn]["DatasetStats"]["TotalEntries"] for arn in final}
    assert counts == {train_arn: len(train), test_arn: len(test)}, (
        f"DatasetStats TotalEntries {sorted(counts.values())!r} disagree with the listed entries"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
