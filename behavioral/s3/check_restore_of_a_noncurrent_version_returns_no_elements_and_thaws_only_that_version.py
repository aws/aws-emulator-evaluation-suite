"""restore-of-a-noncurrent-version-returns-no-elements-and-thaws-only-that-version."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-of-a-noncurrent-version-returns-no-elements-and-thaws-only-that-version"
GROUP = "archive-restore"
SERVICES = ["s3"]

_OBJ = "archive/report.csv"
_STATE_MSG = "The operation is not valid for the object's storage class"


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _remove_version(s3, bucket: str, version: str) -> None:
    try:
        s3.delete_object(Bucket=bucket, Key=_OBJ, VersionId=version)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchVersion"):
            raise


def _remove_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _elements(resp: dict) -> dict:
    """What a parsed response carries beyond its metadata, plus the restore-path header if sent."""
    found = {k: v for k, v in resp.items() if k != "ResponseMetadata"}
    headers = resp["ResponseMetadata"].get("HTTPHeaders", {})
    if "x-amz-restore-output-path" in headers:
        found["x-amz-restore-output-path"] = headers["x-amz-restore-output-path"]
    return found


def _thawed(ctx, s3, bucket: str, version: str) -> str:
    """The version's Restore header once its restore finished; raises when the budget runs out."""
    left = ctx.time_left()
    budget = 900.0 if left is None else max(5.0, min(900.0, left - 45.0))
    until = time.monotonic() + budget
    while True:
        marker = s3.head_object(Bucket=bucket, Key=_OBJ, VersionId=version).get("Restore") or ""
        if 'ongoing-request="false"' in marker:
            return marker
        if time.monotonic() > until:
            raise AssertionError(f"restore unfinished after {budget:.0f}s; Restore {marker!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """RestoreObject naming a noncurrent archived version answers with no response elements and
    makes only that version's bytes readable; the current archived version stays refused.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/restoring-objects.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rnv-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _remove_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    older_body = f"quarter,total\nq1,{len(bucket)}\n".encode()
    newer_body = f"quarter,total\nq2,{len(bucket) * 3}\n".encode()
    older = s3.put_object(Bucket=bucket, Key=_OBJ, Body=older_body, StorageClass="GLACIER")
    ctx.on_cleanup(lambda v=older["VersionId"]: _remove_version(s3, bucket, v))
    newer = s3.put_object(Bucket=bucket, Key=_OBJ, Body=newer_body, StorageClass="GLACIER")
    ctx.on_cleanup(lambda v=newer["VersionId"]: _remove_version(s3, bucket, v))
    assert older["VersionId"] != newer["VersionId"], "two puts to one key shared a version id"

    started = s3.restore_object(
        Bucket=bucket, Key=_OBJ, VersionId=older["VersionId"],
        RestoreRequest={"Days": 1, "GlacierJobParameters": {"Tier": "Expedited"}},
    )
    status = started["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"starting the restore answered HTTP {status!r}, expected 202 Accepted"
    assert _elements(started) == {}, (
        f"the accepted restore returned response elements {_elements(started)!r}"
    )

    ongoing = s3.head_object(Bucket=bucket, Key=_OBJ, VersionId=older["VersionId"])
    assert ongoing.get("Restore") == 'ongoing-request="true"', (
        f"the restored version reads Restore {ongoing.get('Restore')!r} right after the restore"
    )
    current = s3.head_object(Bucket=bucket, Key=_OBJ)
    assert current.get("VersionId") == newer["VersionId"], "the current version changed"
    assert "Restore" not in current, (
        f"the current version, never restored, carries Restore {current.get('Restore')!r}"
    )

    marker = _thawed(ctx, s3, bucket, older["VersionId"])
    assert "expiry-date=" in marker, f"a finished restore names no expiry: {marker!r}"
    read = s3.get_object(Bucket=bucket, Key=_OBJ, VersionId=older["VersionId"])
    assert read["Body"].read() == older_body, "the restored version served other bytes"
    assert read.get("StorageClass") == "GLACIER", (
        f"the restored copy reads StorageClass {read.get('StorageClass')!r}, expected GLACIER"
    )

    refusal = _refused(lambda: s3.get_object(Bucket=bucket, Key=_OBJ))
    assert refusal == ("InvalidObjectState", _STATE_MSG), (
        f"GetObject of the current, still archived version answered {refusal!r}"
    )
    still = s3.head_object(Bucket=bucket, Key=_OBJ)
    assert "Restore" not in still, (
        f"restoring the older version touched the current one: Restore {still.get('Restore')!r}"
    )

    again = s3.restore_object(
        Bucket=bucket, Key=_OBJ, VersionId=older["VersionId"], RestoreRequest={"Days": 2},
    )
    status = again["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"re-restoring a restored version answered HTTP {status!r}, expected 200"
    assert _elements(again) == {}, (
        f"the re-issued restore returned response elements {_elements(again)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
