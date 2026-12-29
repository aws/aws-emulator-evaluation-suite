"""account-regional-bucket-name-of-64-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "account-regional-bucket-name-of-64-characters-rejected"
GROUP = "bucket-namespace"
SERVICES = ["s3"]

_LONGEST = 63


def _gone_ok(undo, *not_found: str):
    """A cleanup that runs ``undo``; only the listed not-found codes count as already removed."""

    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return runner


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


def _named(ctx, suffix: str, length: int) -> str:
    """A fresh bucket name of exactly ``length`` characters ending in ``suffix``."""
    stem = ctx.unique_name("sim2real-nslen-").lower()
    return stem + "a" * (length - len(stem) - len(suffix)) + suffix


def _create_args(ctx, bucket: str) -> dict:
    args = {"Bucket": bucket, "BucketNamespace": "account-regional"}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    return args


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """The account-regional suffix counts toward the 63-character bucket name limit: a 63-character
    account-regional name is created and stores an object, one of 64 characters is refused.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html
    """
    s3 = ctx.client("s3")
    suffix = f"-{ctx.account}-{ctx.region}-an"
    at_limit = _named(ctx, suffix, _LONGEST)
    past_limit = _named(ctx, suffix, _LONGEST + 1)
    assert (len(at_limit), len(past_limit)) == (_LONGEST, _LONGEST + 1), (
        f"built names of {len(at_limit)} and {len(past_limit)} characters"
    )

    s3.create_bucket(**_create_args(ctx, at_limit))
    ctx.on_cleanup(_gone_ok(lambda b=at_limit: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_object(Bucket=at_limit, Key="edge.txt", Body=b"sixty-three")
    ctx.on_cleanup(_gone_ok(lambda b=at_limit: s3.delete_object(Bucket=b, Key="edge.txt"),
                            "NoSuchBucket"))
    body = s3.get_object(Bucket=at_limit, Key="edge.txt")["Body"].read()
    assert body == b"sixty-three", f"the 63-character bucket returned {body!r}"

    # Registered first: if the refused create were accepted, this removes what it made.
    ctx.on_cleanup(_gone_ok(lambda b=past_limit: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    got = _refused(lambda: s3.create_bucket(**_create_args(ctx, past_limit)))
    assert got == ("InvalidBucketName", "The specified bucket is not valid."), (
        f"a 64-character account-regional name answered {got!r}"
    )
    control = _head_status(s3, at_limit)
    assert control == "200", f"HeadBucket on the 63-character bucket gave {control!r}"
    absent = _head_status(s3, past_limit)
    assert absent == "404", f"after the refusal HeadBucket on the 64-character name gave {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
