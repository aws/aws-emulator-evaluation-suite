"""account-regional-namespace-on-a-name-without-the-suffix-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "account-regional-namespace-on-a-name-without-the-suffix-rejected"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateBucket with the account-regional namespace header refuses a name that lacks the
    account and Region suffix and creates nothing; the same name in the global namespace is
    created and serves an object.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/gpbucketnamespaces.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-nsbare-").lower()
    base = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        base["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}

    # Registered before the refused call so an unexpected acceptance is removed too.
    ctx.on_cleanup(_gone_ok(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    got = _refused(lambda: s3.create_bucket(BucketNamespace="account-regional", **base))
    want = ("InvalidNamespaceHeader",
            "The requested bucket name did not include the account-regional namespace suffix, "
            "but the provided x-amz-bucket-namespace header value is account-regional. Specify "
            "-[accountId]-[region]-an as the bucket name suffix to create a bucket in your "
            "account-regional namespace, or remove the header.")
    assert got == want, f"an account-regional create of a name without the suffix answered {got!r}"
    absent = _head_status(s3, bucket)
    assert absent == "404", f"after the refusal HeadBucket gave {absent!r}, expected 404"

    s3.create_bucket(**base)
    s3.put_object(Bucket=bucket, Key="global.txt", Body=b"global namespace")
    ctx.on_cleanup(_gone_ok(lambda b=bucket: s3.delete_object(Bucket=b, Key="global.txt"),
                            "NoSuchBucket"))
    body = s3.get_object(Bucket=bucket, Key="global.txt")["Body"].read()
    assert body == b"global namespace", f"the global-namespace bucket returned {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
