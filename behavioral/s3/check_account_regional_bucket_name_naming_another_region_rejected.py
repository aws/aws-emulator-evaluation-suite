"""account-regional-bucket-name-naming-another-region-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "account-regional-bucket-name-naming-another-region-rejected"
GROUP = "bucket-namespace"
SERVICES = ["s3"]

def _gone_ok(undo, *not_found: str):
    """A cleanup that runs ``undo``; only the listed not-found codes count as already removed."""

    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return runner


def _poll(read, done, what: str, ctx, cap: float = 60.0):
    """Read until ``done(value)`` holds, within the check's budget; raise naming the last value."""
    left = ctx.time_left()
    limit = cap if left is None else max(5.0, min(cap, left - 30.0))
    deadline = time.monotonic() + limit
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled; last read {value!r}")
        time.sleep(1.0)


def _refused(call) -> tuple:
    """(code, message) of the refusal ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    status = answer.get("ResponseMetadata", {}).get("HTTPStatusCode")
    raise AssertionError(f"the request was accepted with HTTP {status!r}")


def _head_status(s3, bucket: str) -> str:
    """The HTTP status HeadBucket answers for ``bucket``, as a string."""
    try:
        return str(s3.head_bucket(Bucket=bucket)["ResponseMetadata"]["HTTPStatusCode"])
    except ClientError as exc:
        return exc.response["Error"]["Code"]


def _region_of(s3, bucket: str):
    """The Region HeadBucket reports for ``bucket``, or None while it answers 404."""
    try:
        answer = s3.head_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "404":
            return None
        raise
    return answer["ResponseMetadata"]["HTTPHeaders"].get("x-amz-bucket-region")


def _create_args(ctx, bucket: str) -> dict:
    args = {"Bucket": bucket, "BucketNamespace": "account-regional"}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    return args


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An account-regional namespace bucket name must carry the Region the request creates it in:
    a suffix naming another Region is refused and no bucket appears; the same prefix with this
    Region's suffix is created.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/gpbucketnamespaces.html
    """
    s3 = ctx.client("s3")
    # A Region code written only into the name; no request is sent to that Region.
    other = "us-west-2" if ctx.region == "us-east-2" else "us-east-2"
    prefix = ctx.unique_name("sim2real-nsrgn-").lower()
    wrong = f"{prefix}-{ctx.account}-{other}-an"
    right = f"{prefix}-{ctx.account}-{ctx.region}-an"

    # Registered first: if the refused create were accepted, this removes what it made.
    ctx.on_cleanup(_gone_ok(lambda b=wrong: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    got = _refused(lambda: s3.create_bucket(**_create_args(ctx, wrong)))
    want = ("InvalidBucketNamespace",
            "The requested bucket is an account-regional namespace bucket, but the requested "
            f"region '{other}' does not match the current region '{ctx.region}'. Specify the "
            "targeted region in the bucket name.")
    assert got == want, f"a name naming {other!r} sent to {ctx.region!r} answered {got!r}"
    absent = _head_status(s3, wrong)
    assert absent == "404", f"after the refusal HeadBucket on the wrong name gave {absent!r}"

    s3.create_bucket(**_create_args(ctx, right))
    ctx.on_cleanup(_gone_ok(lambda b=right: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    where = _poll(lambda: _region_of(s3, right), lambda v: v is not None,
                  f"HeadBucket on {right}", ctx)
    assert where == ctx.region, f"the bucket named for {ctx.region!r} reports Region {where!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
