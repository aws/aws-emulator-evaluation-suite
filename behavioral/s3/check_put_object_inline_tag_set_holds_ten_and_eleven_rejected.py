"""put-object-inline-tag-set-holds-ten-and-eleven-rejected."""
from __future__ import annotations

from urllib.parse import urlencode

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-inline-tag-set-holds-ten-and-eleven-rejected"
GROUP = "tagging"
SERVICES = ["s3"]

_LIMIT = 10
_TOO_MANY_MESSAGE = "Object tags cannot be greater than 10"


def _tag_header(count: int, flavour: str) -> tuple[str, dict]:
    """A URL-encoded x-amz-tagging value with ``count`` distinct keys, and the set it encodes."""
    pairs = {f"attr-{i:02d}": f"{flavour}-{i}" for i in range(count)}
    return urlencode(pairs), pairs


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call returns; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the request was accepted, expected a refusal; it returned {out!r}")


def _head_code(s3, bucket: str, key: str) -> str:
    """The error code HeadObject answers for ``key``; an existing object fails the check."""
    try:
        meta = s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"object {key!r} exists ({meta.get('ContentLength')!r} bytes)")


def _remove_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket; only NoSuchBucket counts as gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutObject stores an inline tag set of exactly ten tags and refuses eleven with
    BadRequest, writing no object, so the per-object tag limit holds on the upload itself.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-tagging.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-tagcap-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    at_limit_key = "uploads/ten-tags.txt"
    header, wanted = _tag_header(_LIMIT, "kept")
    s3.put_object(Bucket=bucket, Key=at_limit_key, Body=b"ten tags ride along", Tagging=header)
    stored = s3.get_object_tagging(Bucket=bucket, Key=at_limit_key)["TagSet"]
    stored_map = {t["Key"]: t["Value"] for t in stored}
    assert len(stored) == _LIMIT and stored_map == wanted, (
        f"an upload carrying {_LIMIT} inline tags stored {len(stored)} tags {stored_map!r}; "
        f"expected {wanted!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=at_limit_key)
    assert body["TagCount"] == _LIMIT, (
        f"GetObject reports TagCount {body.get('TagCount')!r} for the ten-tag object"
    )

    over_key = "uploads/eleven-tags.txt"
    header, _ = _tag_header(_LIMIT + 1, "dropped")
    code, message = _refusal(
        lambda: s3.put_object(Bucket=bucket, Key=over_key, Body=b"one tag too many",
                              Tagging=header)
    )
    assert (code, message) == ("BadRequest", _TOO_MANY_MESSAGE), (
        f"an upload carrying {_LIMIT + 1} inline tags was refused with {(code, message)!r}; "
        f"expected {('BadRequest', _TOO_MANY_MESSAGE)!r}"
    )
    missing = _head_code(s3, bucket, over_key)
    assert missing == "404", f"HeadObject on the refused key answered {missing!r}, expected '404'"

    listed = [
        obj["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="uploads/")
        for obj in page.get("Contents", [])
    ]
    assert listed == [at_limit_key], (
        f"the bucket lists {listed!r} under uploads/; only the ten-tag upload should exist"
    )
    still = s3.get_object_tagging(Bucket=bucket, Key=at_limit_key)["TagSet"]
    assert {t["Key"]: t["Value"] for t in still} == wanted, (
        f"the refused upload disturbed the stored ten-tag set: {still!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
