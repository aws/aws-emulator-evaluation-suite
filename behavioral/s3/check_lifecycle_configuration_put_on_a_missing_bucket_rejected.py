"""lifecycle-configuration-put-on-a-missing-bucket-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-configuration-put-on-a-missing-bucket-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]

_MISSING = ("NoSuchBucket", "The specified bucket does not exist")


def _lifecycle(rule_id: str, days: int) -> dict:
    return {
        "Rules": [
            {
                "ID": rule_id,
                "Filter": {"Prefix": "archive/"},
                "Status": "Enabled",
                "Expiration": {"Days": days},
            }
        ]
    }


def _code_and_message(fn) -> tuple[str, str]:
    """(code, message) of the S3 error ``fn`` raises; a success raises with its response."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _head_status(s3, bucket: str) -> str:
    try:
        s3.head_bucket(Bucket=bucket)
    except ClientError as exc:
        return str(exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode"))
    return "200"


def _drop_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_bucket(ctx, s3, bucket: str) -> None:
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)


def _rule_ids(s3, bucket: str) -> list:
    return [r.get("ID") for r in s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lifecycle configuration sent to a bucket name that is not a bucket, never created or
    already deleted, is refused with NoSuchBucket and creates no bucket, while the same
    configuration is stored on a live bucket.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketLifecycleConfiguration.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/ErrorResponses.html
    """
    s3 = ctx.client("s3")
    live = ctx.unique_name("lcmiss-live-")
    doomed = ctx.unique_name("lcmiss-gone-")
    never = ctx.unique_name("lcmiss-none-")

    _make_bucket(ctx, s3, live)
    ctx.on_cleanup(lambda b=live: _drop_bucket(s3, b))

    s3.put_bucket_lifecycle_configuration(
        Bucket=live, LifecycleConfiguration=_lifecycle("archive-expiry", 30)
    )
    deadline = time.monotonic() + 60.0
    while True:
        try:
            stored = _rule_ids(s3, live)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchLifecycleConfiguration":
                raise
            stored = []
        if stored == ["archive-expiry"] or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert stored == ["archive-expiry"], f"the live bucket should hold rule archive-expiry; read {stored!r}"

    refused = _code_and_message(
        lambda: s3.put_bucket_lifecycle_configuration(
            Bucket=never, LifecycleConfiguration=_lifecycle("archive-expiry", 30)
        )
    )
    assert refused == _MISSING, f"a lifecycle put on a never-created bucket gave {refused!r}, expected {_MISSING!r}"
    assert _head_status(s3, never) == "404", "the refused lifecycle put left a bucket behind under its name"
    read_none = _code_and_message(lambda: s3.get_bucket_lifecycle_configuration(Bucket=never))
    assert read_none == _MISSING, f"GetBucketLifecycleConfiguration on the never-created name gave {read_none!r}"

    _make_bucket(ctx, s3, doomed)
    ctx.on_cleanup(lambda b=doomed: _drop_bucket(s3, b))
    s3.delete_bucket(Bucket=doomed)
    deadline = time.monotonic() + 120.0
    while True:
        head = _head_status(s3, doomed)
        if head == "404" or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert head == "404", f"HeadBucket on the deleted bucket should answer 404; answered {head!r}"
    after_delete = _code_and_message(
        lambda: s3.put_bucket_lifecycle_configuration(
            Bucket=doomed, LifecycleConfiguration=_lifecycle("late-rule", 7)
        )
    )
    assert after_delete == _MISSING, f"a lifecycle put on the deleted bucket gave {after_delete!r}, expected {_MISSING!r}"
    assert _head_status(s3, doomed) == "404", "the deleted bucket answers HeadBucket again after the refused put"

    kept = _rule_ids(s3, live)
    assert kept == ["archive-expiry"], f"the live bucket's rules changed to {kept!r} after the refusals"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
