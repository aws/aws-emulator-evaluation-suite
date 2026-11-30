
"""s3-pab-empty-configuration-put-rejected-invalid-request."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-pab-empty-configuration-put-rejected-invalid-request"
GROUP = "public-access-block-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A PutPublicAccessBlock naming no member at all is refused InvalidRequest, not accepted as four
    Falses that would unblock the bucket, and the stored block survives unchanged.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-pab-empty-")

    code, message = _error(lambda: s3.put_public_access_block(
        Bucket=bucket, PublicAccessBlockConfiguration={}))
    assert code == "InvalidRequest", (
        f"a PublicAccessBlockConfiguration with no member must be refused InvalidRequest; got {code!r}"
    )
    assert message == "Must specify at least one configuration.", (
        f"expected the exact refusal message; got {message!r}"
    )
    after = _pab(s3, bucket)
    assert after == {f: True for f in _FLAGS}, (
        f"the refused put must leave the creation default in place, all four True; got {after!r}"
    )

    # Positive control: one member is enough, and it replaces the document.
    _put_pab(s3, bucket, BlockPublicPolicy=True)
    one = _pab(s3, bucket)
    assert one == {"BlockPublicAcls": False, "IgnorePublicAcls": False, "BlockPublicPolicy": True,
                   "RestrictPublicBuckets": False}, (
        f"a single-member put must be accepted and read back with the other three False; got {one!r}"
    )


def _new_bucket(ctx, s3, prefix: str, **create_kw) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name, **create_kw}
    # us-east-1 is the one region where CreateBucket rejects an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc



_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def _pab(s3, bucket: str) -> dict:
    """The bucket's PublicAccessBlockConfiguration document, exactly as returned."""
    return s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]


def _put_pab(s3, bucket: str, **flags) -> None:
    """Write a PublicAccessBlockConfiguration carrying exactly the members passed."""
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=dict(flags))



def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises when the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
