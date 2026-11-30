
"""s3-pab-ignore-public-acls-denies-anonymous-get-of-a-public-read-object."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-pab-ignore-public-acls-denies-anonymous-get-of-a-public-read-object"
GROUP = "public-access-block-exposure"
SERVICES = ["s3"]

_BODY = b"order_id,total\nORD001,199.99\n"


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BlockPublicAcls off but IgnorePublicAcls on: a public-read object ACL is accepted, yet an
    unsigned GET of the object is still AccessDenied. The positive control, on the same object,
    clears IgnorePublicAcls and requires the identical GET to return the exact bytes.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-pab-anonget-", ObjectOwnership="ObjectWriter")
    # The three-member shape. IgnorePublicAcls is True from the start and never cleared before the
    # denial is read, so the denial is the durable state, not a sample of propagation.
    _put_pab(s3, bucket, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True)

    s3.put_object(Bucket=bucket, Key="orders/today.csv", Body=_BODY, ACL="public-read")
    owner = s3.get_object(Bucket=bucket, Key="orders/today.csv")["Body"].read()
    assert owner == _BODY, f"the owner must read back the bytes written; got {owner!r}"

    code, message = _client_error(lambda: _anon(ctx).get_object(Bucket=bucket, Key="orders/today.csv"))
    assert (code, message) == ("AccessDenied", "Access Denied"), (
        f'with IgnorePublicAcls True an unsigned GET of a public-read object must be denied '
        f'AccessDenied "Access Denied"; got {(code, message)!r} — otherwise the gap would leave the '
        f"bucket exposed"
    )

    # Positive control: the same request succeeds once the one setting that masked the grant goes.
    _put_pab(s3, bucket, BlockPublicAcls=False, IgnorePublicAcls=False, BlockPublicPolicy=True,
             RestrictPublicBuckets=True)
    _poll(lambda: _outcome(lambda: _anon(ctx).get_object(Bucket=bucket, Key="orders/today.csv")),
          lambda o: o == "OK", timeout_s=120.0,
          description="an unsigned GET succeeds once IgnorePublicAcls is cleared")
    got = _anon(ctx).get_object(Bucket=bucket, Key="orders/today.csv")["Body"].read()
    assert got == _BODY, (
        f"the unsigned GET must return the object's exact bytes once the grant is honoured; got {got!r}"
    )


def _new_bucket(ctx, s3, prefix: str, **create_kw) -> str:
    """A uniquely-named, tagged bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name, **create_kw}
    # us-east-1 is the one region where CreateBucket rejects an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket; any other failure raises."""
    from botocore.exceptions import ClientError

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
    """A fresh unsigned S3 client (botocore UNSIGNED) against the same target as ctx.

    A unique user_agent_extra per call defeats ctx.client's cache so each call opens its own
    connection: measured on real AWS, an anonymous AccessDenied sticks to the keep-alive connection
    that received it, so a client that was denied BEFORE a block was relaxed keeps being denied on
    that connection for minutes, while a new connection is allowed at once. One attempt only, because
    the access decision is the subject.
    """
    import uuid

    from botocore import UNSIGNED
    from botocore.config import Config

    return ctx.client(
        "s3",
        config=Config(signature_version=UNSIGNED, retries={"max_attempts": 1},
                      user_agent_extra=f"anon-{uuid.uuid4().hex[:8]}"),
    )



def _client_error(fn) -> tuple[str, str]:
    """The AWS error's (Code, Message); raises when the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(
        f"expected the call to be rejected, but it SUCCEEDED and returned {result!r}"
    )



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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
