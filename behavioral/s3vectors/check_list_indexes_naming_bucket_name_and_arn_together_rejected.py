"""list-indexes-naming-bucket-name-and-arn-together-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-indexes-naming-bucket-name-and-arn-together-rejected"
GROUP = "index-listing"
SERVICES = ["s3vectors"]

_BOTH_MSG = "Must specify either vectorBucketName or vectorBucketArn but not both"


def _gone_ok(undo):
    """Run ``undo``; NotFoundException means already deleted, any other refusal raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _names(s3v, ctx, **selector) -> list[str]:
    """Every index name ListIndexes yields for ``selector``, following nextToken."""
    names: list[str] = []
    token = None
    while (ctx.time_left() or 900.0) > 30:
        page = s3v.list_indexes(**selector, **({"nextToken": token} if token else {}))
        names.extend(i["indexName"] for i in page["indexes"])
        token = page.get("nextToken")
        if not token:
            return names
    raise AssertionError(f"ran out of time paging ListIndexes; {len(names)} names read")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListIndexes takes the bucket by name or by ARN, both listing the same indexes; naming it
    both ways in one request is refused with ValidationException.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_S3VectorBuckets_ListIndexes.html
    """
    s3v = ctx.client("s3vectors")
    bucket = ctx.unique_name("sim2real-lixsel-").lower()
    s3v.create_vector_bucket(vectorBucketName=bucket, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda b=bucket: s3v.delete_vector_bucket(vectorBucketName=b)))
    bucket_arn = s3v.get_vector_bucket(vectorBucketName=bucket)["vectorBucket"]["vectorBucketArn"]
    want_arn = rf"arn:[^:]+:s3vectors:{re.escape(ctx.region)}:{ctx.account}:bucket/{re.escape(bucket)}"
    assert re.fullmatch(want_arn, bucket_arn), f"bucket ARN has an unexpected form: {bucket_arn!r}"

    made = {"alpha-idx", "beta-idx"}
    for name in sorted(made):
        s3v.create_index(
            vectorBucketName=bucket, indexName=name, dataType="float32", dimension=2,
            distanceMetric="cosine", tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(_gone_ok(
            lambda b=bucket, i=name: s3v.delete_index(vectorBucketName=b, indexName=i)))

    # A new index can take a moment to list; wait until both selectors show both.
    deadline = time.monotonic() + min(60.0, max(5.0, (ctx.time_left() or 900.0) - 60))
    while True:
        by_name = _names(s3v, ctx, vectorBucketName=bucket)
        by_arn = _names(s3v, ctx, vectorBucketArn=bucket_arn)
        if set(by_name) == made and set(by_arn) == made:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"by name {by_name!r}, by ARN {by_arn!r}; expected {sorted(made)!r}")
        time.sleep(1.0)
    assert by_name == by_arn, f"name listing {by_name!r} and ARN listing {by_arn!r} disagree"

    got = _refusal(lambda: s3v.list_indexes(vectorBucketName=bucket, vectorBucketArn=bucket_arn))
    assert got == ("ValidationException", _BOTH_MSG), (
        f"naming the bucket by name and ARN together gave {got!r}, "
        f"expected ('ValidationException', {_BOTH_MSG!r})"
    )

    after = _names(s3v, ctx, vectorBucketArn=bucket_arn)
    assert after == by_arn, f"after the refusal the ARN listing was {after!r}, expected {by_arn!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
