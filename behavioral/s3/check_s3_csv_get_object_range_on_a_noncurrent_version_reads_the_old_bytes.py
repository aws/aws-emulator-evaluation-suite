"""s3-csv-get-object-range-on-a-noncurrent-version-reads-the-old-bytes."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-csv-get-object-range-on-a-noncurrent-version-reads-the-old-bytes"
GROUP = "csv-object-range"
SERVICES = ["s3"]

_NEWER = b"Name,Age,Country,Email\nJohn,25,US,john@example.com\nJane,30,UK,jane@example.com"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A suffix or open-ended Range with VersionId clamps to THAT version's own last byte, not
    the longer overwrite's, and the body and VersionId returned are the original's, not the latest's.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-rng-")
    v1 = _seed(s3, bucket)["VersionId"]
    v2 = _seed(s3, bucket, body=_NEWER)["VersionId"]
    assert len(_NEWER) > len(_CSV) + 10, "test setup: the overwrite must be longer than the original"
    old_size, new_size = len(_CSV), len(_NEWER)

    suffix_old = _slice(s3.get_object(Bucket=bucket, Key=_KEY, VersionId=v1, Range="bytes=-10"))
    want = (206, v1, _CSV[-10:], f"bytes {old_size - 10}-{old_size - 1}/{old_size}", 10)
    assert suffix_old == want, (
        f"a suffix Range on the OLD version must clamp to ITS OWN last byte, not the longer "
        f"latest version's; want (status, VersionId, body, ContentRange, ContentLength) {want!r}, "
        f"got {suffix_old!r}"
    )

    open_start = old_size - 5
    open_old = _slice(s3.get_object(Bucket=bucket, Key=_KEY, VersionId=v1, Range=f"bytes={open_start}-"))
    want = (206, v1, _CSV[open_start:], f"bytes {open_start}-{old_size - 1}/{old_size}", old_size - open_start)
    assert open_old == want, (
        f"an open-ended Range on the OLD version must clamp to ITS OWN end, not the latest's; "
        f"want {want!r}, got {open_old!r}"
    )

    suffix_latest = _slice(s3.get_object(Bucket=bucket, Key=_KEY, Range="bytes=-10"))
    want = (206, v2, _NEWER[-10:], f"bytes {new_size - 10}-{new_size - 1}/{new_size}", 10)
    assert suffix_latest == want, (
        f"the same suffix Range, unqualified, must clamp to the LATEST, longer version's end "
        f"instead; want {want!r}, got {suffix_latest!r}"
    )


def _slice(resp: dict) -> tuple:
    """(status, VersionId, body, ContentRange, ContentLength) of a ranged GetObject."""
    return (resp["ResponseMetadata"]["HTTPStatusCode"], resp.get("VersionId"), resp["Body"].read(),
            resp.get("ContentRange"), resp["ContentLength"])


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_bucket(ctx, s3, prefix: str, **extra) -> str:
    """A fresh bucket under ctx.unique_name whose teardown is registered right after the create."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name, **extra}
    # us-east-1 is S3's region-pinned default: CreateBucket rejects an explicit LocationConstraint there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every version and delete marker, then the bucket; a failure raises."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads") or []:
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
            if resp.get("Errors"):
                raise AssertionError(
                    f"could not delete {len(resp['Errors'])} version(s) in {bucket}: "
                    f"{resp['Errors'][:3]!r}"
                )
    s3.delete_bucket(Bucket=bucket)


#: The CSV the scenario reads back: a header and three rows, no trailing newline.
_CSV = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"
_KEY = "sample.csv"


def _estate_bucket(ctx, s3, prefix: str) -> str:
    """A versioned bucket whose default encryption is SSE-KMS with the AWS managed key."""
    bucket = _new_bucket(ctx, s3, prefix)
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]},
    )
    return bucket


def _seed(s3, bucket: str, body: bytes = _CSV, **kwargs) -> dict:
    """PutObject the CSV with the Content-Type a .csv upload carries."""
    return s3.put_object(Bucket=bucket, Key=_KEY, Body=body, ContentType="text/csv", **kwargs)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
