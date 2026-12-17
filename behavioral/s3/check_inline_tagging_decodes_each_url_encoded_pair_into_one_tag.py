"""inline-tagging-decodes-each-url-encoded-pair-into-one-tag."""
from __future__ import annotations

from urllib.parse import quote, urlencode

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inline-tagging-decodes-each-url-encoded-pair-into-one-tag"
GROUP = "object-tagging"
SERVICES = ["s3"]

# Every character S3 allows in a tag besides letters and digits, plus two keys that differ by case.
_PAIRS = [
    ("cost center", "a+b"),
    ("route", "/north/east:7"),
    ("formula", "k=v"),
    ("contact", "ops@example.com"),
    ("Tier", "gold_1.5"),
    ("tier", "silver-2"),
]


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-tagenc-")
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


def _pairs(tag_set) -> set:
    return {(t["Key"], t["Value"]) for t in tag_set}


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A percent-encoded x-amz-tagging header becomes one tag per pair, keys and values decoded,
    and holds exactly the tag set the XML tagging body stores for the same pairs.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-tagging.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    want = set(_PAIRS)

    header = urlencode(_PAIRS, quote_via=quote, safe="")
    s3.put_object(Bucket=bucket, Key="inline.txt", Body=b"tagged at upload", Tagging=header)
    inline = s3.get_object_tagging(Bucket=bucket, Key="inline.txt")["TagSet"]
    assert len(inline) == len(_PAIRS), (
        f"the header carried {len(_PAIRS)} pairs but GetObjectTagging returned {len(inline)} "
        f"entries: {inline!r}")
    assert _pairs(inline) == want, (
        f"decoded tag set {sorted(_pairs(inline))!r}, expected {sorted(want)!r}")

    body = s3.get_object(Bucket=bucket, Key="inline.txt")
    assert body.get("TagCount") == len(_PAIRS), (
        f"GetObject reported TagCount {body.get('TagCount')!r}, expected {len(_PAIRS)}")
    assert body["Body"].read() == b"tagged at upload", "the object body changed on a tagged upload"

    s3.put_object(Bucket=bucket, Key="subresource.txt", Body=b"tagged afterwards")
    s3.put_object_tagging(Bucket=bucket, Key="subresource.txt", Tagging={
        "TagSet": [{"Key": k, "Value": v} for k, v in _PAIRS]})
    later = s3.get_object_tagging(Bucket=bucket, Key="subresource.txt")["TagSet"]
    assert _pairs(later) == _pairs(inline), (
        f"the XML tag set {sorted(_pairs(later))!r} differs from the header's "
        f"{sorted(_pairs(inline))!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
