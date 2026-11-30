"""directory-bucket-policy-admits-only-create-session-rejected."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-policy-admits-only-create-session-rejected"
GROUP = "directory-bucket-policy"
SERVICES = ["s3"]

# Availability Zone ids that serve S3 Express One Zone directory buckets, per region.
_EXPRESS_ZONE = {
    "us-east-1": "use1-az4",
    "us-east-2": "use2-az1",
    "us-west-2": "usw2-az1",
    "eu-west-1": "euw1-az1",
    "ap-northeast-1": "apne1-az1",
}
_NO_POLICY = "The bucket policy does not exist"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a call is refused with; a call that succeeds raises."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_policy(s3, bucket: str) -> None:
    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchBucketPolicy"):
            raise


def _policy(account: str, bucket_arn: str, action: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnAccountSessions",
            "Effect": "Allow",
            "Principal": {"AWS": account},
            "Action": action,
            "Resource": bucket_arn,
        }],
    })


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A directory bucket, addressed by its base--zone-id--x-s3 name, stores a policy granting
    s3express:CreateSession on its s3express ARN and refuses one naming any other action.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-security-iam-example-bucket-policies.html
    """
    zone = _EXPRESS_ZONE.get(ctx.region)
    assert zone, f"no S3 Express One Zone Availability Zone id is listed for {ctx.region!r}"
    s3 = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    bucket = f"{ctx.unique_name('sim2real-dbp-')}--{zone}--x-s3"

    made = s3.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    arn = made.get("BucketArn", "")
    parts = arn.split(":")
    assert len(parts) == 6 and parts[2:5] == ["s3express", ctx.region, ctx.account] \
        and parts[5] == f"bucket/{bucket}", (
        f"CreateBucket returned BucketArn of shape {parts[2:5]!r} with resource "
        f"{parts[5:]!r}, expected s3express/{ctx.region}/<account> and bucket/<name>"
    )

    bad = _policy(ctx.account, arn, "s3:GetObject")
    got = _refusal(lambda: s3.put_bucket_policy(Bucket=bucket, Policy=bad))
    assert got == ("MalformedPolicy", "Policy has invalid action"), (
        f"a directory bucket policy granting s3:GetObject was answered {got!r}"
    )
    missing = _refusal(lambda: s3.get_bucket_policy(Bucket=bucket))
    assert missing == ("NoSuchBucketPolicy", _NO_POLICY), (
        f"the refused policy left something readable: {missing!r}"
    )

    good = _policy(ctx.account, arn, "s3express:CreateSession")
    s3.put_bucket_policy(Bucket=bucket, Policy=good)
    ctx.on_cleanup(lambda b=bucket: _drop_policy(s3, b))
    stored = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    statements = stored.get("Statement", [])
    assert len(statements) == 1, f"expected one stored statement, read {len(statements)}"
    st = statements[0]
    assert st.get("Action") == "s3express:CreateSession" and st.get("Resource") == arn, (
        f"stored statement Action={st.get('Action')!r}, Resource matches ARN: "
        f"{st.get('Resource') == arn}"
    )

    s3.delete_bucket_policy(Bucket=bucket)
    gone = _refusal(lambda: s3.get_bucket_policy(Bucket=bucket))
    assert gone == ("NoSuchBucketPolicy", _NO_POLICY), (
        f"after DeleteBucketPolicy the read was answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
