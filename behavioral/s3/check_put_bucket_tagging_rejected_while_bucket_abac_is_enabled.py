"""put-bucket-tagging-rejected-while-bucket-abac-is-enabled."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-bucket-tagging-rejected-while-bucket-abac-is-enabled"
GROUP = "abac"
SERVICES = ["s3"]


def _gone_ok(undo, *gone: str):
    """Wrap ``undo`` so only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _tag_set(s3, bucket: str) -> dict[str, str]:
    return {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=bucket)["TagSet"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With ABAC enabled a bucket's tags are managed only through TagResource, so PutBucketTagging
    is refused and the tag set stays as it was; once ABAC is disabled the same call succeeds.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketAbac.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-abactag-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    original = {"sim2real": CHECK, "stage": "initial"}
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in original.items()]}
    )
    assert _tag_set(s3, bucket) == original, (
        f"with ABAC disabled the bucket tags read back as {_tag_set(s3, bucket)!r}, expected {original!r}"
    )

    s3.put_bucket_abac(Bucket=bucket, AbacStatus={"Status": "Enabled"})
    status = s3.get_bucket_abac(Bucket=bucket)["AbacStatus"]
    assert status == {"Status": "Enabled"}, f"GetBucketAbac after enabling answered {status!r}"

    replacement = {"sim2real": CHECK, "stage": "replaced"}
    tagging = {"TagSet": [{"Key": k, "Value": v} for k, v in replacement.items()]}
    got = _refusal(lambda: s3.put_bucket_tagging(Bucket=bucket, Tagging=tagging))
    want = (
        "BadRequest",
        "This S3 general purpose bucket has attribute-based access control (ABAC) enabled. "
        "To add tags to this bucket, initiate a TagResource request. "
        "To delete tags from this bucket, initiate an UntagResource request.",
    )
    assert got == want, f"PutBucketTagging under ABAC answered {got!r}, expected {want!r}"
    kept = _tag_set(s3, bucket)
    assert kept == original, f"the refused PutBucketTagging changed the tags to {kept!r}"

    s3.put_bucket_abac(Bucket=bucket, AbacStatus={"Status": "Disabled"})
    status = s3.get_bucket_abac(Bucket=bucket)["AbacStatus"]
    assert status == {"Status": "Disabled"}, f"GetBucketAbac after disabling answered {status!r}"
    s3.put_bucket_tagging(Bucket=bucket, Tagging=tagging)
    applied = _tag_set(s3, bucket)
    assert applied == replacement, (
        f"with ABAC disabled again the same PutBucketTagging left tags {applied!r}, "
        f"expected {replacement!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
