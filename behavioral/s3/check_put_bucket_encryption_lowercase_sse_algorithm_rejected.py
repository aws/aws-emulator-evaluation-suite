"""put-bucket-encryption-lowercase-sse-algorithm-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-bucket-encryption-lowercase-sse-algorithm-rejected"
GROUP = "default-encryption"
SERVICES = ["s3"]

_SCHEMA_MSG = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _rule(algorithm: str) -> dict:
    return {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": algorithm}}]}


def _default_algorithm(s3, bucket: str) -> str:
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    return rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A default-encryption SSEAlgorithm differing from an allowed value only by case is refused,
    and objects written afterwards keep the previous default until the exact value is applied.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-s3-ssecase-")

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    # Positive control: an allowed value is stored and applied to a new object.
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=_rule("aws:kms"))
    assert _default_algorithm(s3, bucket) == "aws:kms", (
        f"default after the kms rule was {_default_algorithm(s3, bucket)!r}, expected 'aws:kms'"
    )
    s3.put_object(Bucket=bucket, Key="before.txt", Body=b"written under the kms default")
    before = s3.head_object(Bucket=bucket, Key="before.txt").get("ServerSideEncryption")
    assert before == "aws:kms", f"object before the refusal was encrypted with {before!r}"

    got = _refusal(
        lambda: s3.put_bucket_encryption(
            Bucket=bucket, ServerSideEncryptionConfiguration=_rule("aes256")
        )
    )
    assert got == ("MalformedXML", _SCHEMA_MSG), (
        f"a lowercase 'aes256' algorithm answered {got!r}, expected MalformedXML with the "
        "schema-validation message"
    )

    kept = _default_algorithm(s3, bucket)
    assert kept == "aws:kms", f"the refused rule changed the stored default to {kept!r}"
    s3.put_object(Bucket=bucket, Key="after-refusal.txt", Body=b"written after the refusal")
    after = s3.head_object(Bucket=bucket, Key="after-refusal.txt").get("ServerSideEncryption")
    assert after == "aws:kms", (
        f"an object written after the refused rule was encrypted with {after!r}, not 'aws:kms'"
    )

    # The exact-case neighbour is accepted and takes effect on the data plane.
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=_rule("AES256"))
    s3.put_object(Bucket=bucket, Key="after-fix.txt", Body=b"written under the AES256 default")
    fixed = s3.head_object(Bucket=bucket, Key="after-fix.txt").get("ServerSideEncryption")
    assert fixed == "AES256", f"an object written after the AES256 rule was encrypted with {fixed!r}"
    assert _default_algorithm(s3, bucket) == "AES256", (
        f"stored default after the AES256 rule was {_default_algorithm(s3, bucket)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
