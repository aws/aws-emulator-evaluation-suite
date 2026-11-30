"""s3-copy-object-from-typo-prefix-rejected-nosuchkey."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-copy-object-from-typo-prefix-rejected-nosuchkey"
GROUP = "prefix-resolution"
SERVICES = ["s3"]

_SEED = {
    "source/orders-a.csv": "order_id\nORD001\n",
    "source/orders-b.csv": "order_id\nORD002\n",
}


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A copy-source prefix is matched as a literal string: a prefix one character short of the real
    one lists zero keys, and a CopyObject built from that same short prefix is rejected NoSuchKey
    rather than silently resolving to the real prefix's object.
    """
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-scn-typo-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        # us-east-1 is S3's implicit default region; CreateBucket rejects an explicit
        # LocationConstraint there (only other regions require one).
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "true"}]})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))

    for key, body in _SEED.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body.encode())

    # Cardinality of the real prefix first, so the typo comparison below has a baseline.
    real = _list(s3, bucket, "source/")
    assert real == sorted(_SEED), (
        f"setup seeded {sorted(_SEED)} but listing prefix 'source/' returned {real!r}"
    )

    # --- the one broken thing: the instruction's typo'd prefix, one character short.
    typo_page = s3.list_objects_v2(Bucket=bucket, Prefix="sourc/")
    assert typo_page["KeyCount"] == 0, (
        f"prefix 'sourc/' should match nothing, but ListObjectsV2 reported KeyCount="
        f"{typo_page['KeyCount']!r} with keys "
        f"{[o['Key'] for o in typo_page.get('Contents') or []]!r} -- prefixes are literal, not fuzzy"
    )
    assert "Contents" not in typo_page, (
        f"a zero-key ListObjectsV2 must omit Contents entirely; got "
        f"{typo_page.get('Contents')!r}"
    )

    from botocore.exceptions import ClientError

    try:
        s3.copy_object(
            Bucket=bucket,
            Key="destination/orders-a.csv",
            CopySource={"Bucket": bucket, "Key": "sourc/orders-a.csv"},
        )
        raise AssertionError(
            "copying from the typo'd prefix succeeded; real AWS rejects it, so there is no error"
        )
    except ClientError as exc:
        copy_err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    assert copy_err == ("NoSuchKey", "The specified key does not exist."), (
        f"copying from the typo'd prefix should be rejected NoSuchKey with the exact message "
        f"AWS returns for a missing key, got {copy_err!r}"
    )

    # --- the effect is absent: nothing landed at the destination.
    assert _list(s3, bucket, "destination/") == [], (
        f"the rejected copy still produced "
        f"{_list(s3, bucket, 'destination/')!r} under destination/"
    )
    head_code = _error_code(lambda: s3.head_object(Bucket=bucket, Key="destination/orders-a.csv"))
    assert head_code == "404", (
        f"destination/orders-a.csv should not exist after the rejected copy; HeadObject gave "
        f"{head_code!r}"
    )

    # --- the positive control: the identical call against the CORRECT key succeeds.
    s3.copy_object(
        Bucket=bucket,
        Key="destination/orders-a.csv",
        CopySource={"Bucket": bucket, "Key": "source/orders-a.csv"},
    )
    got = s3.get_object(Bucket=bucket, Key="destination/orders-a.csv")["Body"].read().decode()
    assert got == _SEED["source/orders-a.csv"], (
        f"the control copy landed the wrong body: {got!r}"
    )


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


def _list(s3, bucket: str, prefix: str) -> list[str]:
    """Every key under prefix, paginated. The account is shared, so page one is not the answer."""
    keys: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket.

    A failed delete raises: only the bucket's own not-found code means the work is already done.
    """
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
            ]
            if objs:
                resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
                errors = resp.get("Errors") or []
                assert not errors, f"delete_objects on {bucket} reported errors: {errors!r}"
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
