"""tag-resource-rejects-tag-key-outside-allowed-character-set."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-rejects-tag-key-outside-allowed-character-set"
GROUP = "tagging"
SERVICES = ["s3", "s3control"]

_NOT_VALID = (
    "InvalidTag",
    "This request contains a tag key or value that isn't valid. Valid characters include "
    "the following: [a-zA-Z+-=._:/]. Tag keys can contain up to 128 characters. Tag values "
    "can contain up to 256 characters.",
)


def expect_error(fn, code: str, message: str) -> None:
    """Assert ``fn`` raises exactly ``(code, message)``; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err["Message"]) == (code, message), (
            f"got ({err['Code']!r}, {err['Message']!r}), expected ({code!r}, {message!r})"
        )
        return
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource refuses a tag key holding a character outside S3Control's allowed set on a
    bucket's ARN, and a key built only from that allowed set on the same bucket is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_TagResource.html
    """
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    bucket = ctx.unique_name("sim2real-xsvc-s3cbadkey-")
    arn = f"arn:aws:s3:::{bucket}"

    # us-east-1 refuses an explicit LocationConstraint naming itself; every other region needs one.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_undo_create(s3, bucket))

    expect_error(
        lambda: s3c.tag_resource(
            AccountId=ctx.account, ResourceArn=arn, Tags=[{"Key": "bad#key", "Value": "x"}]
        ),
        *_NOT_VALID,
    )

    rejected = _tag_map(s3c, ctx.account, arn)
    assert rejected == {}, f"the refused tag key landed on the bucket anyway: {rejected!r}"

    # Positive control: the same bucket accepts a key built only from the allowed character set.
    s3c.tag_resource(AccountId=ctx.account, ResourceArn=arn, Tags=[{"Key": "good.key:1", "Value": "x"}])
    accepted = _tag_map(s3c, ctx.account, arn)
    assert accepted == {"good.key:1": "x"}, f"the allowed tag key read back as {accepted!r}"


def _tag_map(s3c, account: str, arn: str) -> dict:
    resp = s3c.list_tags_for_resource(AccountId=account, ResourceArn=arn)
    return {t["Key"]: t["Value"] for t in resp.get("Tags", [])}


def _undo_create(s3, name: str):
    def undo() -> None:
        try:
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    return undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
