"""upload-part-copy-from-a-tagged-source-completes-with-an-empty-tag-set."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-from-a-tagged-source-completes-with-an-empty-tag-set"
GROUP = "object-tagging"
SERVICES = ["s3"]

_SOURCE_TAGS = {("stage", "raw"), ("owner", "etl")}
_PAYLOAD = b"ledger rows 0001-0400\n" * 64


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-upcopy-")
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=name: _remove_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _remove_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket; only NoSuchBucket means it is gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"DeleteObjects left {len(errors)} object(s): {errors[:2]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _abort_upload(s3, bucket: str, key: str, upload_id: str) -> None:
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchUpload":
            raise


def _tag_pairs(s3, bucket: str, key: str) -> set:
    return {(t["Key"], t["Value"]) for t in s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]}


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An object assembled by UploadPartCopy from a tagged source carries the source's bytes but
    no tags, so GetObjectTagging returns an empty TagSet, while CopyObject keeps the source's tags.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPartCopy.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)

    s3.put_object(Bucket=bucket, Key="source.csv", Body=_PAYLOAD, Tagging="stage=raw&owner=etl")
    assert _tag_pairs(s3, bucket, "source.csv") == _SOURCE_TAGS, "the source lost its upload tags"

    dest = "assembled.csv"
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=dest)["UploadId"]
    ctx.on_cleanup(lambda u=upload_id: _abort_upload(s3, bucket, dest, u))
    part = s3.upload_part_copy(Bucket=bucket, Key=dest, UploadId=upload_id, PartNumber=1,
                               CopySource={"Bucket": bucket, "Key": "source.csv"})
    s3.complete_multipart_upload(Bucket=bucket, Key=dest, UploadId=upload_id, MultipartUpload={
        "Parts": [{"PartNumber": 1, "ETag": part["CopyPartResult"]["ETag"]}]})

    assembled = s3.get_object_tagging(Bucket=bucket, Key=dest)["TagSet"]
    assert assembled == [], f"the assembled object has tags {assembled!r}, expected an empty TagSet"
    got = s3.get_object(Bucket=bucket, Key=dest)
    assert "TagCount" not in got, f"GetObject reported TagCount {got.get('TagCount')!r} for no tags"
    assert got["Body"].read() == _PAYLOAD, "the assembled object does not hold the source's bytes"

    s3.copy_object(Bucket=bucket, Key="copied.csv",
                   CopySource={"Bucket": bucket, "Key": "source.csv"})
    copied = _tag_pairs(s3, bucket, "copied.csv")
    assert copied == _SOURCE_TAGS, f"CopyObject gave tags {sorted(copied)!r}, expected the source's"
    after = _tag_pairs(s3, bucket, "source.csv")
    assert after == _SOURCE_TAGS, f"the source's tags became {sorted(after)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
