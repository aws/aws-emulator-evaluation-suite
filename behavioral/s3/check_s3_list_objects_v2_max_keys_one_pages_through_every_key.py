"""s3-list-objects-v2-max-keys-one-pages-through-every-key."""

from __future__ import annotations

import hashlib
import time

from behavioral_harness import tags

CHECK = "s3-list-objects-v2-max-keys-one-pages-through-every-key"
GROUP = "bucket-compare"
SERVICES = ["s3"]

# The bytes and prefixes the two seeded folders hold: the
# assertions depend on the 14-byte length and on the two folder names differing.
_BODY = b"Hello world!!."
_DIR1 = "mydocuments/"
_DIR2 = "yourdocuments/"
_LEAF = "sample.txt"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Prefix-scoped MaxKeys=1 pagination walks one folder's keys at a time and never admits the
    other folder's key, which a per-folder size comparison depends on to total each folder alone.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, "sim2real-scn-page-")
    keys = sorted([_DIR1 + _LEAF, _DIR1 + "b.txt", _DIR2 + _LEAF])
    for key in keys:
        s3.put_object(Bucket=bucket, Key=key, Body=_BODY)

    dir1_keys = [k for k in keys if k.startswith(_DIR1)]
    dir2_keys = [k for k in keys if k.startswith(_DIR2)]

    dir1_pages = _walk_prefix(s3, bucket, _DIR1)
    walked1 = [[o["Key"] for o in p.get("Contents") or []] for p in dir1_pages]
    assert walked1 == [[k] for k in dir1_keys], (
        f"Prefix={_DIR1!r} MaxKeys=1 must walk {[[k] for k in dir1_keys]!r} one key per page; "
        f"got {walked1!r}"
    )
    assert [p["IsTruncated"] for p in dir1_pages] == [True, False], (
        f"{_DIR1!r} holds two keys, so its pages must read IsTruncated True, False; got "
        f"{[p['IsTruncated'] for p in dir1_pages]!r}"
    )
    assert "NextContinuationToken" not in dir1_pages[-1], (
        f"the last page under {_DIR1!r} must carry no token; got "
        f"{dir1_pages[-1].get('NextContinuationToken')!r}"
    )
    leaked_into_dir1 = set().union(*walked1) & set(dir2_keys)
    assert not leaked_into_dir1, (
        f"Prefix={_DIR1!r} pagination admitted a key outside the prefix: {leaked_into_dir1!r}"
    )

    dir2_pages = _walk_prefix(s3, bucket, _DIR2)
    walked2 = [[o["Key"] for o in p.get("Contents") or []] for p in dir2_pages]
    assert walked2 == [[k] for k in dir2_keys], (
        f"Prefix={_DIR2!r} MaxKeys=1 must walk {[[k] for k in dir2_keys]!r}; got {walked2!r}"
    )
    assert [p["IsTruncated"] for p in dir2_pages] == [False], (
        f"{_DIR2!r} holds one key, so its single page must read IsTruncated False; got "
        f"{[p['IsTruncated'] for p in dir2_pages]!r}"
    )
    assert "NextContinuationToken" not in dir2_pages[-1], (
        f"the only page under {_DIR2!r} must carry no token; got "
        f"{dir2_pages[-1].get('NextContinuationToken')!r}"
    )
    leaked_into_dir2 = set().union(*walked2) & set(dir1_keys)
    assert not leaked_into_dir2, (
        f"Prefix={_DIR2!r} pagination admitted a key outside the prefix: {leaked_into_dir2!r}"
    )

    assert [o["Key"] for o in _list_all(s3, bucket)] == keys, (
        "the unfiltered, unpaged listing must still agree on the full set"
    )


def _walk_prefix(s3, bucket: str, prefix: str) -> list[dict]:
    """Every ListObjectsV2 page under `prefix`, walked one key at a time via MaxKeys=1."""
    pages = []
    token = None
    while True:
        kwargs = {"Bucket": bucket, "Prefix": prefix, "MaxKeys": 1}
        if token:
            kwargs["ContinuationToken"] = token
        resp = s3.list_objects_v2(**kwargs)
        pages.append(resp)
        assert len(pages) <= 10, f"MaxKeys=1 under {prefix!r} must not need {len(pages)} pages"
        token = resp.get("NextContinuationToken")
        if not resp.get("IsTruncated"):
            break
        assert token, f"a truncated page must carry NextContinuationToken; got {resp!r}"
    return pages


def _make_bucket(ctx, prefix: str, *, hardened: bool = True) -> str:
    """A bucket under ctx.unique_name, cleanup registered at once; optionally hardened like the estate.

    The estate's buckets are versioned, SSE-S3 by default, fully public-access-blocked and carry an
    enforce-TLS deny policy. Cleanup is registered BEFORE the hardening calls so a failure in any of
    them cannot strand the bucket.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is region-pinned S3 behaviour: there CreateBucket must OMIT LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    if hardened:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
        s3.put_bucket_encryption(
            Bucket=bucket,
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
            },
        )
        s3.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
    return bucket


def _list_all(s3, bucket: str, **kwargs) -> list[dict]:
    """Every ListObjectsV2 Contents entry, paginated: page one is not the answer."""
    out: list[dict] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, **kwargs):
        out.extend(page.get("Contents") or [])
    return out


def _md5_etag(body: bytes) -> str:
    """The quoted ETag S3 gives a single-part, SSE-S3 (or unencrypted) object: its hex MD5."""
    return '"' + hashlib.md5(body).hexdigest() + '"'


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket.

    The estate's buckets are versioned, so a plain delete_object leaves noncurrent versions behind
    and delete_bucket fails BucketNotEmpty.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
            ]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        # NoSuchBucket: the check already deleted it as part of what it grades -- nothing leaked.
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
