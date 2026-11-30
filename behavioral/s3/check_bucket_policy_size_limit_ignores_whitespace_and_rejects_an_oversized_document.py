"""bucket-policy-size-limit-ignores-whitespace-and-rejects-an-oversized-document."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-policy-size-limit-ignores-whitespace-and-rejects-an-oversized-document"
GROUP = "bucket-policy"
SERVICES = ["s3"]

_LIMIT = 20480
_TOO_LARGE = (
    "MalformedPolicy",
    f"Normalized policy document exceeds the maximum allowed size of {_LIMIT} bytes",
)


def _refusal(fn):
    """The (Code, Message) a refused call raises; a call that succeeds raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _policy_of(account: str, bucket: str, compact_bytes: int) -> dict:
    """A policy whose whitespace-free JSON is exactly ``compact_bytes`` long.

    It grants only this account's root GetObject on padding prefixes nobody writes to.
    """
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "PaddedGrant",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": "s3:GetObject",
                "Resource": [],
            }
        ],
    }
    resources = doc["Statement"][0]["Resource"]

    def size() -> int:
        return len(json.dumps(doc, separators=(",", ":")).encode())

    # Each resource adds at most 89 bytes (a 63-character bucket name plus quotes and a comma), so
    # stopping at 128 bytes short leaves a positive remainder that the last resource pads out.
    n = 0
    while size() < compact_bytes - 128:
        resources.append(f"arn:aws:s3:::{bucket}/pad{n:04d}/*")
        n += 1
    short = compact_bytes - size()
    assert short > 0, f"the padding overshot {compact_bytes} bytes by {-short}"
    resources[-1] = f"arn:aws:s3:::{bucket}/pad{n - 1:04d}{'q' * short}/*"
    assert size() == compact_bytes, f"built a {size()}-byte policy, wanted {compact_bytes}"
    return doc


def _delete_bucket(s3, name: str) -> None:
    try:
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _delete_policy(s3, name: str) -> None:
    try:
        s3.delete_bucket_policy(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketPolicy measures its size limit on the normalized document, not the bytes sent: a
    pretty-printed policy over 25 KB that is 20000 bytes compact is stored, and a 21504-byte compact
    one is refused as over the normalized limit, leaving the stored policy unchanged.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/Welcome.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-polsize-").lower()
    params: dict = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    oversized = json.dumps(_policy_of(ctx.account, bucket, 21 * 1024), separators=(",", ":"))
    fitting = _policy_of(ctx.account, bucket, 20000)
    indented = json.dumps(fitting, indent=4)
    assert len(indented.encode()) > 25 * 1024, f"the indented policy is {len(indented)} bytes"

    # A compact 21 KB document on a bucket with no policy: refused, and still no policy.
    got = _refusal(lambda: s3.put_bucket_policy(Bucket=bucket, Policy=oversized))
    assert got == _TOO_LARGE, f"a {len(oversized)}-byte compact policy was answered with {got!r}"
    absent = _refusal(lambda: s3.get_bucket_policy(Bucket=bucket))
    assert absent == ("NoSuchBucketPolicy", "The bucket policy does not exist"), (
        f"after the refused put, GetBucketPolicy answered {absent!r}"
    )

    # Over 25 KB as sent, but 20000 bytes without its whitespace: stored.
    s3.put_bucket_policy(Bucket=bucket, Policy=indented)
    ctx.on_cleanup(lambda: _delete_policy(s3, bucket))
    stored = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert stored == fitting, "the stored policy is not the indented document that was sent"

    # The oversized document again, now that a policy exists: refused, the stored one untouched.
    got = _refusal(lambda: s3.put_bucket_policy(Bucket=bucket, Policy=oversized))
    assert got == _TOO_LARGE, f"a {len(oversized)}-byte compact replacement was answered with {got!r}"
    kept = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert kept == fitting, "the refused replacement changed the stored policy"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
