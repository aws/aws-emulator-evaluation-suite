
"""s3-pab-ignore-public-acls-denies-anonymous-list-of-a-public-read-bucket."""

from __future__ import annotations

import itertools

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-pab-ignore-public-acls-denies-anonymous-list-of-a-public-read-bucket"
GROUP = "public-access-block-exposure"
SERVICES = ["s3"]

_ANON_PROBES = itertools.count()


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """IgnorePublicAcls denies an anonymous ListObjectsV2 on a public-read bucket ACL.

    The bucket-ACL grant (ListBucket) and the object-ACL grant (GetObject) are separate
    authorization decisions; clearing the block must then expose the one key written.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-pab-anonlist-", ObjectOwnership="ObjectWriter")
    _put_pab(s3, bucket, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True)

    s3.put_object(Bucket=bucket, Key="exports/part-0001.csv", Body=b"a,b\n1,2\n")
    s3.put_bucket_acl(Bucket=bucket, ACL="public-read")

    code, message = _error_code_and_message(lambda: _anon(ctx).list_objects_v2(Bucket=bucket))
    assert code == "AccessDenied", (
        f"with IgnorePublicAcls True an unsigned ListObjectsV2 on a public-read bucket must be "
        f"AccessDenied; got {code!r}"
    )
    assert message == "Access Denied", f"unexpected AccessDenied message; got {message!r}"

    _put_pab(s3, bucket, BlockPublicAcls=False, IgnorePublicAcls=False, BlockPublicPolicy=True,
             RestrictPublicBuckets=True)
    _poll(lambda: _outcome(lambda: _anon(ctx).list_objects_v2(Bucket=bucket)), lambda o: o == "OK",
          timeout_s=120.0, description="an unsigned list succeeds once IgnorePublicAcls is cleared")
    keys = [o["Key"] for o in _anon(ctx).list_objects_v2(Bucket=bucket).get("Contents") or []]
    assert keys == ["exports/part-0001.csv"], (
        f"once the bucket ACL is honoured the unsigned list must return exactly the one key; got "
        f"{keys!r}"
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
    """Delete every object VERSION and delete marker, then the bucket; a failed delete raises."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise



_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def _pab(s3, bucket: str) -> dict:
    """The bucket's PublicAccessBlockConfiguration document, exactly as returned."""
    return s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]


def _put_pab(s3, bucket: str, **flags) -> None:
    """Write a PublicAccessBlockConfiguration carrying exactly the members passed."""
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=dict(flags))



def _anon(ctx):
    """An S3 client from ctx that sends NO SigV4 signature (botocore UNSIGNED).

    Each call returns a distinct client, and so a fresh connection: measured on real AWS, an
    anonymous AccessDenied sticks to the keep-alive connection that received it, so a client denied
    BEFORE a block was relaxed keeps being denied on that connection for minutes, while a fresh one
    is allowed at once. A distinct user_agent_extra gives ctx.client a distinct cache key.
    """
    from botocore import UNSIGNED
    from botocore.config import Config

    cfg = Config(signature_version=UNSIGNED, retries={"max_attempts": 1},
                 user_agent_extra=f"anon-probe/{next(_ANON_PROBES)}")
    return ctx.client("s3", config=cfg)



def _error_code_and_message(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises when the call unexpectedly SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")



def _outcome(fn) -> str:
    """"OK" when fn() succeeds, else the AWS error code it raised — for polling an access decision."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"



def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Bounded poll: return the first probe() result satisfying predicate, else fail loudly."""
    import time

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
