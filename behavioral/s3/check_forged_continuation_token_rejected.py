"""forged-continuation-token-rejected."""

from __future__ import annotations

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "forged-continuation-token-rejected"
GROUP = "subdirectory-listing"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A continuation token the service never issued fails InvalidArgument with AWS's exact
    message, not a silent wrong page; the genuine token from page one resumes a delimited listing
    exactly where page one ended.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    for d in ("alpha/", "bravo/", "charlie/"):
        s3.put_object(Bucket=bucket, Key=d + "x.txt", Body=b"x")

    first = s3.list_objects_v2(Bucket=bucket, Delimiter="/", MaxKeys=1)
    assert _prefixes(first) == ["alpha/"], f"page 1 was {_prefixes(first)!r}"
    token = first.get("NextContinuationToken")
    assert token, f"a truncated page must carry NextContinuationToken; got {first.get('IsTruncated')!r}"

    code, status, message = _error(lambda: s3.list_objects_v2(
        Bucket=bucket, Delimiter="/", ContinuationToken="bravo/"))
    assert (code, status, message) == (
        "InvalidArgument", 400, "The continuation token provided is incorrect"
    ), (
        f"a forged token (a plain key) returned {code!r}/{status!r}/{message!r}, expected "
        f'InvalidArgument/400/"The continuation token provided is incorrect"'
    )

    second = s3.list_objects_v2(Bucket=bucket, Delimiter="/", MaxKeys=1, ContinuationToken=token)
    assert _prefixes(second) == ["bravo/"], (
        f"positive control: the issued token must resume at bravo/; got {_prefixes(second)!r}"
    )
    assert second.get("ContinuationToken") == token, (
        f"the response echoes ContinuationToken={second.get('ContinuationToken')!r}"
    )


def _bucket(ctx, s3, prefix: str = "sim2real-scn-subdir-") -> str:
    """A fresh, tagged bucket under a sim2real name; its teardown is registered before anything
    is seeded."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    # us-east-1 is the one region that rejects an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _prefixes(resp: dict) -> list[str]:
    """The CommonPrefixes of one listing page, in the order the service returned them."""
    return [p["Prefix"] for p in resp.get("CommonPrefixes") or []]


def _error(fn) -> tuple[str, int, str]:
    """Call fn(); return the ClientError (code, HTTP status, message).

    Raises when the call SUCCEEDS instead of returning a falsy sentinel.
    """
    try:
        resp = fn()
    except ClientError as exc:
        return (
            exc.response.get("Error", {}).get("Code"),
            exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode"),
            exc.response.get("Error", {}).get("Message"),
        )
    raise AssertionError(
        f"the call succeeded (HTTP "
        f"{resp.get('ResponseMetadata', {}).get('HTTPStatusCode')!r}); real AWS rejects it"
    )


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete the bucket policy, every object version and delete marker, then the bucket.

    list_object_versions covers a plain bucket as well as a versioned one, and a bucket holding
    only noncurrent versions still refuses DeleteBucket with BucketNotEmpty.
    """
    s3 = ctx.client("s3")
    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucketPolicy", "NoSuchBucket"):
            raise
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
