
"""s3-pab-block-public-policy-rejects-a-re-put-of-the-policy-it-let-stand."""

from __future__ import annotations

import json
import secrets

from behavioral_harness import tags

CHECK = "s3-pab-block-public-policy-rejects-a-re-put-of-the-policy-it-let-stand"
GROUP = "public-access-block-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BlockPublicPolicy lets an existing public policy stand but refuses a re-write of the same
    policy with AccessDenied and S3's message, leaving the stored policy unchanged."""
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-pab-reput-")
    # S3 counts a grant conditioned on aws:Referer as public; the per-run secret keeps it unusable.
    policy = _public_read_policy(bucket, secrets.token_urlsafe(32))
    _put_pab(s3, bucket, BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=False,
             RestrictPublicBuckets=True)
    _poll(lambda: _outcome(lambda: s3.put_bucket_policy(Bucket=bucket, Policy=policy)),
          lambda o: o == "OK", timeout_s=120.0,
          description="the public policy is accepted while BlockPublicPolicy is off")

    _put_pab(s3, bucket, BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True,
             RestrictPublicBuckets=True)
    standing = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert [st.get("Sid") for st in standing.get("Statement") or []] == ["PublicRead"], (
        f"enabling BlockPublicPolicy must leave the existing policy in place; it reads {standing!r}"
    )

    _poll(lambda: _outcome(lambda: s3.put_bucket_policy(Bucket=bucket, Policy=policy)),
          lambda o: o != "OK", timeout_s=120.0,
          description="a re-put of the public policy is refused once BlockPublicPolicy is on")
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    code, message = _rejection(lambda: s3.put_bucket_policy(Bucket=bucket, Policy=policy))
    assert code == "AccessDenied", (
        f"re-writing the public policy under BlockPublicPolicy must be AccessDenied; got {code!r}"
    )
    assert message == (
        f"User: {caller_arn} is not authorized to perform: s3:PutBucketPolicy on resource: "
        f"\"arn:aws:s3:::{bucket}\" because public policies are prevented by the "
        f"BlockPublicPolicy setting in S3 Block Public Access."
    ), f"the BlockPublicPolicy refusal must name the caller, the action and the setting; got {message!r}"
    after = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert after == standing, f"the refused re-put must leave the stored policy unchanged; got {after!r}"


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
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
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


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


def _outcome(fn) -> str:
    """"OK" when fn() succeeds, else the AWS error code it raised — for polling an access decision."""
    from botocore.exceptions import ClientError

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
