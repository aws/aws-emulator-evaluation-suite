"""s3-two-bucket-compare-surfaces-differing-structure-and-size."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-two-bucket-compare-surfaces-differing-structure-and-size"
GROUP = "bucket-compare"
SERVICES = ["s3"]

# The two folder names differ so each bucket's derived prefix is traceable to its own bucket; the
# two bodies under the shared folder name differ in length so a size comparison is non-vacuous.
_BODY_SMALL = b"Hello world!!."
_BODY_LARGE = b"a longer body than the other bucket holds"
_DIR1 = "mydocuments/"
_DIR2 = "yourdocuments/"
_LEAF = "sample.txt"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Comparing two buckets' delimiter listings surfaces a folder one bucket has and the other
    lacks, and a size mismatch under the one folder name both buckets share.
    """
    s3 = ctx.client("s3")
    b1 = _make_bucket(ctx, "sim2real-scn-cmp1-")
    b2 = _make_bucket(ctx, "sim2real-scn-cmp2-")
    s3.put_object(Bucket=b1, Key=_DIR1 + _LEAF, Body=_BODY_SMALL)
    s3.put_object(Bucket=b2, Key=_DIR1 + _LEAF, Body=_BODY_LARGE)
    s3.put_object(Bucket=b2, Key=_DIR2 + _LEAF, Body=_BODY_SMALL)

    root1 = s3.list_objects_v2(Bucket=b1, Delimiter="/")
    prefixes1 = _prefixes(root1)
    assert prefixes1 == [_DIR1], f"bucket 1 holds only {_DIR1!r}; CommonPrefixes={prefixes1!r}"
    assert root1.get("KeyCount") == 1, f"bucket 1 KeyCount must be 1; got {root1.get('KeyCount')!r}"

    root2 = s3.list_objects_v2(Bucket=b2, Delimiter="/")
    prefixes2 = _prefixes(root2)
    assert prefixes2 == [_DIR1, _DIR2], (
        f"bucket 2 holds both folders in UTF-8 order; CommonPrefixes={prefixes2!r}"
    )
    assert root2.get("KeyCount") == 2, f"bucket 2 KeyCount must be 2; got {root2.get('KeyCount')!r}"
    assert "Contents" not in root1 and "Contents" not in root2, (
        f"no object lives at either root; got {root1.get('Contents')!r} and {root2.get('Contents')!r}"
    )

    # Structural difference: bucket 2 has a folder bucket 1 does not.
    extra = set(prefixes2) - set(prefixes1)
    assert extra == {_DIR2}, f"bucket 2's extra folder over bucket 1 must be {{{_DIR2!r}}}; got {extra!r}"

    # Size difference under the folder name the two buckets DO share.
    inner1 = s3.list_objects_v2(Bucket=b1, Prefix=_DIR1, Delimiter="/")
    inner2 = s3.list_objects_v2(Bucket=b2, Prefix=_DIR1, Delimiter="/")
    size1 = inner1["Contents"][0]["Size"]
    size2 = inner2["Contents"][0]["Size"]
    assert (size1, size2) == (len(_BODY_SMALL), len(_BODY_LARGE)), (
        f"under the shared folder {_DIR1!r}, sizes must be {len(_BODY_SMALL)} and "
        f"{len(_BODY_LARGE)}; got {size1!r} and {size2!r}"
    )
    assert size1 != size2, f"the two buckets' objects under {_DIR1!r} must differ in size; both {size1!r}"


# ===== helpers =====
def _make_bucket(ctx, prefix: str, *, hardened: bool = True) -> str:
    """A uniquely-named bucket, optionally versioned, SSE-S3 and fully public-access-blocked.

    Cleanup is registered BEFORE the hardening calls so a failure in any of them cannot strand it.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is region-pinned S3 behaviour: there CreateBucket must OMIT LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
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


def _prefixes(resp: dict) -> list[str]:
    """The CommonPrefixes of one listing page, in the order the service returned them."""
    return [p["Prefix"] for p in resp.get("CommonPrefixes") or []]


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket.

    A versioned bucket keeps noncurrent versions after delete_object, so delete_bucket fails.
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
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty/delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
