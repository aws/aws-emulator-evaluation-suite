"""delimiter-listing-of-the-seeded-estate-names-its-one-subdirectory."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "delimiter-listing-of-the-seeded-estate-names-its-one-subdirectory"
GROUP = "subdirectory-listing"
SERVICES = ["s3"]

#: The estate's one seeded object; the subdirectory is derived from its key.
_ESTATE_KEY = "documents/sample.txt"
_ESTATE_BODY = b"Hello world!!."


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Delimiter='/' listing of a bucket holding one nested object rolls it up into one prefix.

    The object is omitted from Contents, KeyCount counts the rolled-up prefix rather than a key,
    and the prefix then leads back to the object's own bytes.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=bucket, Key=_ESTATE_KEY, Body=_ESTATE_BODY)

    resp = s3.list_objects_v2(Bucket=bucket, Delimiter="/")
    subdirs = _prefixes(resp)
    assert subdirs == ["documents/"], (
        f"a Delimiter='/' listing of a bucket holding only {_ESTATE_KEY!r} reported prefixes "
        f"{subdirs!r}, expected exactly ['documents/']"
    )
    assert _keys(resp) == [], (
        f"the only object lives under documents/, so no key belongs at the root; got {_keys(resp)!r}"
    )
    assert resp["KeyCount"] == 1, (
        f"KeyCount must count the rolled-up prefix (1 prefix + 0 keys); got {resp['KeyCount']!r}"
    )
    assert resp["IsTruncated"] is False, f"a 1-entry listing reported IsTruncated={resp['IsTruncated']!r}"
    assert resp.get("Delimiter") == "/", f"the response echoes Delimiter={resp.get('Delimiter')!r}"

    # The derived prefix leads back to the object: listing under it yields the key and its bytes.
    inner = s3.list_objects_v2(Bucket=bucket, Prefix=subdirs[0], Delimiter="/")
    assert _keys(inner) == [_ESTATE_KEY], (
        f"listing under {subdirs[0]!r} returned keys {_keys(inner)!r}, expected [{_ESTATE_KEY!r}]"
    )
    assert _prefixes(inner) == [], f"documents/ has no sub-subdirectory; got {_prefixes(inner)!r}"
    body = s3.get_object(Bucket=bucket, Key=_keys(inner)[0])["Body"].read()
    assert body == _ESTATE_BODY, f"the listed object holds {body!r}, expected {_ESTATE_BODY!r}"


def _bucket(ctx, s3, prefix: str = "sim2real-scn-subdir-") -> str:
    """A fresh, tagged bucket under a sim2real name; its teardown is registered before anything is seeded."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    # us-east-1 is region-pinned S3 behaviour: there CreateBucket must OMIT LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real:check", "Value": CHECK}]})
    return name


def _prefixes(resp: dict) -> list[str]:
    """The CommonPrefixes of one listing page, in the order the service returned them."""
    return [p["Prefix"] for p in resp.get("CommonPrefixes") or []]


def _keys(resp: dict) -> list[str]:
    """The object keys of one listing page, in the order the service returned them."""
    return [o["Key"] for o in resp.get("Contents") or []]


def _error_code(fn) -> str:
    """The AWS error code fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete the bucket policy, every object VERSION and delete marker, then the bucket.

    Versions matter here: this bucket is versioned, and a bucket holding only noncurrent versions
    still refuses DeleteBucket with BucketNotEmpty. A failed delete raises rather than passing as
    clean (RF-H3): only the resource's own not-found codes mean it is already gone.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucketPolicy", "NoSuchBucket"):
            raise
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
                errors = resp.get("Errors") or []
                if errors:
                    raise AssertionError(f"delete_objects failed for {bucket}: {errors!r}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
