"""bucket-default-storage-class-reads-back-and-steers-later-writes."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-default-storage-class-reads-back-and-steers-later-writes"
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


def _make_bucket(ctx, s3, name: str) -> None:
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )


def _default_class(s3, bucket: str) -> str:
    out = s3.get_bucket_default_storage_class(Bucket=bucket)
    return out["DefaultStorageClassConfiguration"]["DefaultStorageClass"]


def _put(ctx, s3, bucket: str, key: str, **extra) -> None:
    s3.put_object(Bucket=bucket, Key=key, Body=key.encode(), **extra)
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey", "NoSuchBucket")
    )


def _stored_class(s3, bucket: str, key: str) -> str:
    # HeadObject leaves x-amz-storage-class out for STANDARD objects.
    return s3.head_object(Bucket=bucket, Key=key).get("StorageClass", "STANDARD")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A new bucket's default storage class reads STANDARD; the class it is set to reads back and
    is the class of objects written later without the header, while objects already written keep theirs.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-default-storage-class.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-dsc-")
    _make_bucket(ctx, s3, bucket)

    initial = _default_class(s3, bucket)
    assert initial == "STANDARD", f"a new bucket reported default class {initial!r}"

    _put(ctx, s3, bucket, "before-change.txt")

    s3.put_bucket_default_storage_class(
        Bucket=bucket,
        DefaultStorageClassConfiguration={"DefaultStorageClass": "INTELLIGENT_TIERING"},
    )
    changed = _default_class(s3, bucket)
    assert changed == "INTELLIGENT_TIERING", f"after setting INTELLIGENT_TIERING it read {changed!r}"

    _put(ctx, s3, bucket, "after-change.txt")
    _put(ctx, s3, bucket, "explicit-class.txt", StorageClass="STANDARD")

    s3.put_bucket_default_storage_class(
        Bucket=bucket, DefaultStorageClassConfiguration={"DefaultStorageClass": "STANDARD"}
    )
    reverted = _default_class(s3, bucket)
    assert reverted == "STANDARD", f"after setting STANDARD back it read {reverted!r}"
    _put(ctx, s3, bucket, "after-revert.txt")

    listed = {
        o["Key"]: o["StorageClass"]
        for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    }
    expected = {
        "before-change.txt": "STANDARD",
        "after-change.txt": "INTELLIGENT_TIERING",
        "explicit-class.txt": "STANDARD",
        "after-revert.txt": "STANDARD",
    }
    assert listed == expected, f"listed storage classes {listed!r}, expected {expected!r}"
    head = _stored_class(s3, bucket, "after-change.txt")
    assert head == "INTELLIGENT_TIERING", (
        f"HeadObject reports {head!r} for the object written under the INTELLIGENT_TIERING default"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
