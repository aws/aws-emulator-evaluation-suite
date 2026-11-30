
"""s3-pab-restrict-public-buckets-denies-anonymous-get-through-a-public-policy."""

from __future__ import annotations

import itertools
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-pab-restrict-public-buckets-denies-anonymous-get-through-a-public-policy"
GROUP = "public-access-block-exposure"
SERVICES = ["s3"]

_BODY = b"region,revenue\nus,100\n"

_ANON_PROBES = itertools.count()


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With RestrictPublicBuckets on, an unsigned GetObject through a policy S3 reports as public
    (Principal "*" with a secret-Referer condition, IsPublic true) fails with AccessDenied 'Access
    Denied'; once the block is cleared the same GET returns the object's exact bytes."""
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-pab-rpb-")
    s3.put_object(Bucket=bucket, Key="sales/2026.csv", Body=_BODY)
    # Only requests carrying this per-run secret as Referer may read through the grant.
    referer = secrets.token_urlsafe(32)
    _put_pab(s3, bucket, BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=False,
             RestrictPublicBuckets=True)
    _poll(lambda: _outcome(lambda: s3.put_bucket_policy(Bucket=bucket,
                                                        Policy=_public_read_policy(bucket, referer))),
          lambda o: o == "OK", timeout_s=120.0,
          description="the public policy is accepted once BlockPublicPolicy is cleared")
    status = s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"]
    assert status == {"IsPublic": True}, f"precondition: the stored policy is public; got {status!r}"

    code, message = _error_code_and_message(
        lambda: _anon(ctx, referer).get_object(Bucket=bucket, Key="sales/2026.csv"))
    assert code == "AccessDenied", (
        f"with RestrictPublicBuckets True an unsigned GET through a public policy must be "
        f"AccessDenied; got {code!r}"
    )
    assert message == "Access Denied", f"unexpected AccessDenied message; got {message!r}"

    _put_pab(s3, bucket, BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=False,
             RestrictPublicBuckets=False)
    _poll(lambda: _outcome(lambda: _anon(ctx, referer).get_object(Bucket=bucket, Key="sales/2026.csv")),
          lambda o: o == "OK", timeout_s=120.0,
          description="an unsigned GET succeeds once RestrictPublicBuckets is cleared")
    got = _anon(ctx, referer).get_object(Bucket=bucket, Key="sales/2026.csv")["Body"].read()
    assert got == _BODY, f"the unsigned GET must return the object's exact bytes; got {got!r}"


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


def _anon(ctx, referer):
    """An S3 client from ctx that sends NO SigV4 signature (botocore UNSIGNED) and `referer`.

    Each call returns a distinct client, and so a fresh connection: measured on real AWS, an
    anonymous AccessDenied sticks to the keep-alive connection that received it, so a client denied
    BEFORE a block was relaxed keeps being denied on that connection for minutes, while a fresh one
    is allowed at once. A distinct user_agent_extra gives ctx.client a distinct cache key.
    """
    from botocore import UNSIGNED
    from botocore.config import Config

    cfg = Config(signature_version=UNSIGNED, retries={"max_attempts": 1},
                 user_agent_extra=f"anon-probe/{next(_ANON_PROBES)}")
    anon = ctx.client("s3", config=cfg)

    def _add_referer(request, **_):
        request.headers["Referer"] = referer

    anon.meta.events.register("before-sign.s3", _add_referer)
    return anon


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


def _public_read_policy(bucket: str, referer: str) -> str:
    """A bucket policy granting s3:GetObject to every principal sending `referer` — public by S3's
    definition, since aws:Referer does not restrict who the principal is."""
    import json

    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "PublicRead", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {"StringEquals": {"aws:Referer": referer}}}]})


def _account_read_policy(bucket: str, account: str) -> str:
    """A bucket policy granting s3:GetObject to the owning account only — not public."""
    import json

    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "AccountRead", "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"}, "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{bucket}/*"}]})


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
