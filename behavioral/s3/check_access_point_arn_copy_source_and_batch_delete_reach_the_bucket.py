"""access-point-arn-copy-source-and-batch-delete-reach-the-bucket."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-point-arn-copy-source-and-batch-delete-reach-the-bucket"
GROUP = "access-point-data-path"
SERVICES = ["s3", "s3control"]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(Code, Message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _make_bucket(ctx, s3, name: str) -> None:
    create = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)


def _put_through(ctx, s3, ap_arn: str, key: str, body: bytes) -> None:
    """PutObject through the new access point, retrying while it is not yet resolvable."""
    deadline = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) - 60.0))
    attempt = 0
    while True:
        try:
            s3.put_object(Bucket=ap_arn, Key=key, Body=body)
            return
        except ClientError as exc:
            attempt += 1
            if exc.response["Error"]["Code"] != "NoSuchAccessPoint" or attempt >= 10:
                raise
            if time.monotonic() > deadline:
                raise
            time.sleep(min(2.0 * attempt, 8.0))


def _keys(s3, bucket: str) -> list:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A copy source named by access point ARN copies the bucket's bytes, a missing key there is
    NoSuchKey, and DeleteObjects through the access point removes only the named keys.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-service-api-support.html
    """
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    source = ctx.unique_name("sim2real-apcopy-src-")
    target = ctx.unique_name("sim2real-apcopy-dst-")
    point = ctx.unique_name("sim2real-apcopy-")
    body = ("".join(f"row {i:04d};" for i in range(400))).encode()
    digest = hashlib.sha256(body).hexdigest()

    _make_bucket(ctx, s3, source)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=source), "NoSuchBucket"))
    _make_bucket(ctx, s3, target)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=target), "NoSuchBucket"))

    ap_arn = s3c.create_access_point(AccountId=ctx.account, Name=point, Bucket=source)[
        "AccessPointArn"
    ]
    ctx.on_cleanup(_teardown(
        lambda: s3c.delete_access_point(AccountId=ctx.account, Name=point), "NoSuchAccessPoint"
    ))

    keys = ["batch/a.txt", "batch/b.txt", "batch/keep.txt"]
    for k in keys:
        ctx.on_cleanup(_teardown(lambda k=k: s3.delete_object(Bucket=source, Key=k), "NoSuchBucket"))
    _put_through(ctx, s3, ap_arn, keys[0], body)
    for k in keys[1:]:
        s3.put_object(Bucket=ap_arn, Key=k, Body=k.encode())

    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=target, Key="copy.txt"), "NoSuchBucket"))
    s3.copy_object(Bucket=target, Key="copy.txt", CopySource={"Bucket": ap_arn, "Key": keys[0]})
    copied = s3.get_object(Bucket=target, Key="copy.txt")["Body"].read()
    assert hashlib.sha256(copied).hexdigest() == digest, (
        f"the copy holds {len(copied)} bytes not matching the {len(body)}-byte source"
    )

    code, message = _refusal(lambda: s3.copy_object(
        Bucket=target, Key="ghost.txt", CopySource={"Bucket": ap_arn, "Key": "batch/absent.txt"}
    ))
    assert (code, message) == ("NoSuchKey", "The specified key does not exist."), (
        f"copying a missing key through the access point answered {(code, message)!r}"
    )
    code, message = _refusal(lambda: s3.head_object(Bucket=target, Key="ghost.txt"))
    assert (code, message) == ("404", "Not Found"), (
        f"after the refused copy the destination key answered {(code, message)!r}"
    )

    gone = s3.delete_objects(
        Bucket=ap_arn, Delete={"Objects": [{"Key": keys[0]}, {"Key": keys[1]}]}
    )
    deleted = sorted(d["Key"] for d in gone.get("Deleted", []))
    assert deleted == keys[:2], f"DeleteObjects through the access point reported {deleted!r}"
    assert not gone.get("Errors"), f"DeleteObjects reported errors {gone.get('Errors')!r}"

    remaining = _keys(s3, source)
    assert remaining == [keys[2]], f"the bucket lists {remaining!r} after the batch delete"
    kept = s3.get_object(Bucket=source, Key=keys[2])["Body"].read()
    assert kept == keys[2].encode(), f"the unnamed key reads {kept!r} after the batch delete"
    survivor = s3.get_object(Bucket=target, Key="copy.txt")["Body"].read()
    assert survivor == copied, "the copy changed when its source was deleted"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
