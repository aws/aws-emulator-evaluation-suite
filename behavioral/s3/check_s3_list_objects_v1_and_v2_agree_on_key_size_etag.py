"""s3-list-objects-v1-and-v2-agree-on-key-size-etag."""

from __future__ import annotations

import hashlib
import time

from behavioral_harness import tags

CHECK = "s3-list-objects-v1-and-v2-agree-on-key-size-etag"
GROUP = "bucket-compare"
SERVICES = ["s3"]

# The assertions depend on the 14-byte length and on the two folder names differing.
_BODY = b"Hello world!!."
_DIR1 = "mydocuments/"
_DIR2 = "yourdocuments/"
_LEAF = "sample.txt"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListObjects (v1) and ListObjectsV2 report the same (Key, Size, ETag) triples in key order.

    Only v1 carries Owner by default and v2 reports KeyCount, so both views come from one store.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, "sim2real-scn-v1v2-")
    seeded = {
        _DIR2 + _LEAF: _BODY,
        _DIR1 + _LEAF: _BODY,
        _DIR1 + "notes.txt": b"a longer second document",
    }
    for key, body in seeded.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body)

    v2 = s3.list_objects_v2(Bucket=bucket)
    v1 = s3.list_objects(Bucket=bucket)
    t2 = [(o["Key"], o["Size"], o["ETag"]) for o in v2.get("Contents") or []]
    t1 = [(o["Key"], o["Size"], o["ETag"]) for o in v1.get("Contents") or []]
    want = [(k, len(seeded[k]), _md5_etag(seeded[k])) for k in sorted(seeded)]
    assert t2 == want, f"ListObjectsV2 must list {want!r} in key order; got {t2!r}"
    assert t1 == t2, f"ListObjects (v1) must agree with v2: v1 {t1!r}, v2 {t2!r}"
    assert v2.get("KeyCount") == 3, f"v2 KeyCount must be 3; got {v2.get('KeyCount')!r}"
    assert all("Owner" in o for o in v1["Contents"]), (
        f"v1 always returns Owner; entries {v1['Contents']!r}"
    )
    assert not any("Owner" in o for o in v2["Contents"]), (
        f"v2 omits Owner unless FetchOwner=true; entries {v2['Contents']!r}"
    )


def _make_bucket(ctx, prefix: str, *, hardened: bool = True) -> str:
    """A uniquely-named bucket, optionally versioned, SSE-S3 encrypted and public-access-blocked.

    Cleanup is registered before the hardening calls so a failure in any of them cannot strand it.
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


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket.

    On a versioned bucket a plain delete_object leaves noncurrent versions, so DeleteBucket fails.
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
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        # NoSuchBucket: the check already deleted it as part of what it grades -- nothing leaked.
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise RuntimeError(f"could not empty/delete bucket {bucket}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty/delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
