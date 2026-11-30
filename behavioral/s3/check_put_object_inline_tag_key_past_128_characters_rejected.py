"""put-object-inline-tag-key-past-128-characters-rejected."""
from __future__ import annotations

from urllib.parse import urlencode

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-inline-tag-key-past-128-characters-rejected"
GROUP = "object-tagging"
SERVICES = ["s3"]

_MAX_KEY_CHARS = 128
_BAD_KEY = ("InvalidTag", "The TagKey you have provided is invalid")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"S3 accepted a request it should refuse; it answered {answer!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object version in ``bucket``, then the bucket; NoSuchBucket means gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _keys_under(s3, bucket: str, prefix: str) -> list:
    found = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        found += [o["Key"] for o in page.get("Contents") or []]
    return found


def _stored_tags(s3, bucket: str, key: str) -> dict:
    return {t["Key"]: t["Value"] for t in s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutObject whose x-amz-tagging key runs to 129 characters is refused InvalidTag and stores
    nothing, while a key of exactly 128 characters, counted as characters not bytes, is stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/tagging-managing.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-tagkeylen-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    cases = {
        "ascii": ("q", "reports/ascii.txt"),
        # a two-byte UTF-8 letter: 128 of them are 256 bytes but 128 Unicode characters
        "multibyte": ("é", "reports/multibyte.txt"),
    }
    for label, (letter, key) in cases.items():
        too_long = urlencode({letter * (_MAX_KEY_CHARS + 1): "kept"})
        got = _refusal(lambda t=too_long, k=key: s3.put_object(
            Bucket=bucket, Key=k, Body=b"payload", Tagging=t))
        assert got == _BAD_KEY, (
            f"a {_MAX_KEY_CHARS + 1}-character {label} tag key gave {got!r}, expected {_BAD_KEY!r}")
        left = _keys_under(s3, bucket, key)
        assert left == [], f"the refused {label} PutObject still stored {left!r}"

        at_limit = letter * _MAX_KEY_CHARS
        body = f"{label} body".encode()
        s3.put_object(Bucket=bucket, Key=key, Body=body, Tagging=urlencode({at_limit: "kept"}))
        stored = _stored_tags(s3, bucket, key)
        assert stored == {at_limit: "kept"}, (
            f"a {_MAX_KEY_CHARS}-character {label} tag key read back as "
            f"{ {len(k): v for k, v in stored.items()}!r} (key length: value)")
        read = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert read == body, f"the {label} object read back {read!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
