"""access-point-arn-delete-bucket-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-point-arn-delete-bucket-rejected"
GROUP = "access-point-scope"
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


def _write_through(ctx, s3, ap_arn: str, key: str, body: bytes) -> None:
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """An access point serves object calls and HeadBucket but refuses DeleteBucket, leaving bucket and
    object in place; by name, an emptied bucket with an attached access point refuses DeleteBucket
    while a twin without one does not, and accepts it once the access point is deleted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-service-api-support.html
    """
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    bucket = ctx.unique_name("sim2real-apdel-")
    twin = ctx.unique_name("sim2real-apdel-twin-")
    point = ctx.unique_name("sim2real-apdel-")
    key = "ledger/entry.txt"
    body = b"written through the access point"

    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.create_bucket(**{**create, "Bucket": twin})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=twin), "NoSuchBucket"))

    created = s3c.create_access_point(AccountId=ctx.account, Name=point, Bucket=bucket)
    ctx.on_cleanup(_teardown(
        lambda: s3c.delete_access_point(AccountId=ctx.account, Name=point), "NoSuchAccessPoint"
    ))
    ap_arn = created["AccessPointArn"]
    assert ap_arn == f"arn:aws:s3:{ctx.region}:{ctx.account}:accesspoint/{point}", (
        "CreateAccessPoint returned an ARN not of the accesspoint/<name> form in this account"
    )

    _write_through(ctx, s3, ap_arn, key, body)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))
    by_name = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert by_name == body, f"the object written through the access point reads by name as {by_name!r}"
    by_point = s3.get_object(Bucket=ap_arn, Key=key)["Body"].read()
    assert by_point == body, f"the object reads through the access point as {by_point!r}"

    head = s3.head_bucket(Bucket=ap_arn)
    status = head["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"HeadBucket through the access point answered HTTP {status!r}"

    code, message = _refusal(lambda: s3.delete_bucket(Bucket=ap_arn))
    assert (code, message) == (
        "MethodNotAllowed", "The specified method is not allowed against this resource."
    ), f"DeleteBucket sent to the access point answered {(code, message)!r}"

    still = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert still == body, f"after the refused delete the object reads {still!r}"
    listed = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]
    assert listed == [key], f"after the refused delete the bucket lists {listed!r}"

    s3.delete_object(Bucket=bucket, Key=key)
    code, message = _refusal(lambda: s3.delete_bucket(Bucket=bucket))
    assert (code, message) == (
        "BucketHasAccessPointsAttached", "Bucket has access points attached and cannot be deleted."
    ), f"DeleteBucket by name with the access point attached answered {(code, message)!r}"
    heads = s3.head_bucket(Bucket=bucket)["ResponseMetadata"]["HTTPStatusCode"]
    assert heads == 200, f"after the refused by-name delete HeadBucket answered HTTP {heads!r}"

    s3.delete_bucket(Bucket=twin)
    code, message = _refusal(lambda: s3.list_objects_v2(Bucket=twin))
    assert (code, message) == ("NoSuchBucket", "The specified bucket does not exist"), (
        f"after DeleteBucket by name, listing the twin bucket answered {(code, message)!r}"
    )

    s3c.delete_access_point(AccountId=ctx.account, Name=point)
    s3.delete_bucket(Bucket=bucket)
    code, message = _refusal(lambda: s3.list_objects_v2(Bucket=bucket))
    assert (code, message) == ("NoSuchBucket", "The specified bucket does not exist"), (
        f"after DeleteBucket by name, listing the bucket answered {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
