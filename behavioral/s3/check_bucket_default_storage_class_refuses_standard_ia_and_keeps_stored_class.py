"""bucket-default-storage-class-refuses-standard-ia-and-keeps-stored-class."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-default-storage-class-refuses-standard-ia-and-keeps-stored-class"
GROUP = "default-storage-class"
SERVICES = ["s3"]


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


def _expect_refused(fn) -> None:
    """Fail unless ``fn`` is refused by the service."""
    try:
        result = fn()
    except ClientError:
        return
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _set_class(s3, bucket: str, value: str):
    return s3.put_bucket_default_storage_class(
        Bucket=bucket, DefaultStorageClassConfiguration={"DefaultStorageClass": value}
    )


def _default_class(s3, bucket: str) -> str:
    out = s3.get_bucket_default_storage_class(Bucket=bucket)
    return out["DefaultStorageClassConfiguration"]["DefaultStorageClass"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A refused STANDARD_IA default leaves the stored default as GetBucketDefaultStorageClass
    reads it, INTELLIGENT_TIERING before and after the refusal, and STANDARD then reads back.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-dscx-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    _set_class(s3, bucket, "INTELLIGENT_TIERING")
    before = _default_class(s3, bucket)
    assert before == "INTELLIGENT_TIERING", f"the accepted default read back as {before!r}"

    _expect_refused(lambda: _set_class(s3, bucket, "STANDARD_IA"))

    after = _default_class(s3, bucket)
    assert after == "INTELLIGENT_TIERING", f"the refused update left the default at {after!r}"

    _set_class(s3, bucket, "STANDARD")
    final = _default_class(s3, bucket)
    assert final == "STANDARD", f"the legal neighbour STANDARD read back as {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
