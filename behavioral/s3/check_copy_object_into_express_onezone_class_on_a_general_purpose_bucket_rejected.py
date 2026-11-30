"""copy-object-into-express-onezone-class-on-a-general-purpose-bucket-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-into-express-onezone-class-on-a-general-purpose-bucket-rejected"
GROUP = "storage-class"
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


def _wipe(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        gone = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if gone:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": gone, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal; an accepted call fails the check with its answer."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused; it returned {reply!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A general purpose bucket refuses CopyObject into the S3 Express One Zone class, both onto a
    new key and in place, leaving the source's class as it was; a copy into STANDARD_IA succeeds.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage-class-intro.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cpyexp-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda b=bucket: _wipe(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    body = b"payload kept in the standard class"
    s3.put_object(Bucket=bucket, Key="origin.txt", Body=body)
    src = {"Bucket": bucket, "Key": "origin.txt"}
    want = ("InvalidStorageClass", "The storage class you specified is not valid")

    onto_new = _refused(lambda: s3.copy_object(
        Bucket=bucket, Key="express.txt", CopySource=src, StorageClass="EXPRESS_ONEZONE",
    ))
    assert onto_new == want, f"copy to a new key in EXPRESS_ONEZONE answered {onto_new!r}"
    try:
        s3.head_object(Bucket=bucket, Key="express.txt")
        raise AssertionError("the refused copy still created express.txt")
    except ClientError as exc:
        status = exc.response["Error"]["Code"]
    assert status == "404", f"HeadObject on the refused copy's key answered {status!r}"

    in_place = _refused(lambda: s3.copy_object(
        Bucket=bucket, Key="origin.txt", CopySource=src, StorageClass="EXPRESS_ONEZONE",
        MetadataDirective="COPY",
    ))
    assert in_place == want, f"in-place copy to EXPRESS_ONEZONE answered {in_place!r}"
    kept = s3.head_object(Bucket=bucket, Key="origin.txt")
    assert kept.get("StorageClass", "STANDARD") == "STANDARD", (
        f"after the refused in-place copy the source class is {kept.get('StorageClass')!r}"
    )

    s3.copy_object(Bucket=bucket, Key="origin.txt", CopySource=src, StorageClass="STANDARD_IA",
                   MetadataDirective="COPY")
    moved = s3.head_object(Bucket=bucket, Key="origin.txt")
    assert moved.get("StorageClass") == "STANDARD_IA", (
        f"the in-place copy to STANDARD_IA left class {moved.get('StorageClass')!r}"
    )
    data = s3.get_object(Bucket=bucket, Key="origin.txt")["Body"].read()
    assert data == body, f"the object read back as {data!r} after its class change"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
