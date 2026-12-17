"""bucket-default-storage-class-configuration-without-a-class-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-default-storage-class-configuration-without-a-class-rejected"
GROUP = "bucket-default-storage-class"
SERVICES = ["s3"]

_REFUSAL = (
    "MalformedXML",
    "The XML you provided was not well-formed or did not validate against our published schema",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless it names a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _stored_default(s3, bucket: str) -> str:
    out = s3.get_bucket_default_storage_class(Bucket=bucket)
    return out["DefaultStorageClassConfiguration"]["DefaultStorageClass"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DefaultStorageClassConfiguration with no DefaultStorageClass element is refused and leaves
    the stored default as it was; the same document carrying a class is then accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketDefaultStorageClass.html
    """
    s3 = ctx.client("s3")
    # The SDK refuses the empty document before sending it; the service's own answer is the subject.
    unchecked = ctx.client("s3", config=Config(parameter_validation=False))
    bucket = ctx.unique_name("sim2real-dscempty-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_bucket_default_storage_class(
        Bucket=bucket,
        DefaultStorageClassConfiguration={"DefaultStorageClass": "INTELLIGENT_TIERING"},
    )
    first = _stored_default(s3, bucket)
    assert first == "INTELLIGENT_TIERING", f"the configured default read back as {first!r}"

    got = _refused(lambda: unchecked.put_bucket_default_storage_class(
        Bucket=bucket, DefaultStorageClassConfiguration={}
    ))
    assert got == _REFUSAL, f"a configuration with no class answered {got!r}, expected {_REFUSAL!r}"

    after = _stored_default(s3, bucket)
    assert after == "INTELLIGENT_TIERING", (
        f"the refused empty configuration changed the stored default to {after!r}"
    )

    unchecked.put_bucket_default_storage_class(
        Bucket=bucket, DefaultStorageClassConfiguration={"DefaultStorageClass": "STANDARD"}
    )
    final = _stored_default(s3, bucket)
    assert final == "STANDARD", f"the same request carrying STANDARD left the default at {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
