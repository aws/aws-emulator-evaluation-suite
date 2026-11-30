"""directory-bucket-lifecycle-transition-minimum-size-header-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-lifecycle-transition-minimum-size-header-rejected"
GROUP = "validation"
SERVICES = ["s3"]

# The Availability Zone ID a directory bucket is placed in, per Region that serves them.
_ZONE_BY_REGION = {
    "us-east-1": "use1-az4",
    "us-east-2": "use2-az1",
    "us-west-2": "usw2-az1",
    "eu-west-1": "euw1-az1",
    "eu-central-1": "euc1-az1",
    "ap-northeast-1": "apne1-az4",
}

_RULES = {
    "Rules": [
        {
            "ID": "expire-scratch",
            "Filter": {"Prefix": "scratch/"},
            "Status": "Enabled",
            "Expiration": {"Days": 3},
        }
    ]
}


def _rejection(fn):
    """(code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, answering {reply!r}")


def _bucket_gone(s3, bucket):
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A directory bucket refuses a lifecycle PUT that names a transition default minimum object
    size and stores nothing, while the same rules without that header are stored and read back.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketLifecycleConfiguration.html
    """
    zone = _ZONE_BY_REGION.get(ctx.region)
    assert zone, f"no directory-bucket zone ID listed for region {ctx.region!r}"
    s3 = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    bucket = f"{ctx.unique_name('sim2real-dblc-')}--{zone}--x-s3"
    s3.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    ctx.on_cleanup(lambda: _bucket_gone(s3, bucket))

    code, message = _rejection(
        lambda: s3.put_bucket_lifecycle_configuration(
            Bucket=bucket,
            LifecycleConfiguration=_RULES,
            TransitionDefaultMinimumObjectSize="varies_by_storage_class",
        )
    )
    assert code == "NotImplemented", f"the PUT with the size header answered code {code!r}"
    assert message == "A header you provided implies functionality that is not implemented", (
        f"the PUT with the size header answered message {message!r}"
    )

    absent_code, absent_message = _rejection(lambda: s3.get_bucket_lifecycle_configuration(Bucket=bucket))
    assert absent_code == "NoSuchLifecycleConfiguration", f"after the refused PUT the read answered code {absent_code!r}"
    assert absent_message == "The bucket lifecycle configuration does not exist", (
        f"after the refused PUT the read answered message {absent_message!r}"
    )

    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration=_RULES)
    stored = s3.get_bucket_lifecycle_configuration(Bucket=bucket)
    rules = [(r["ID"], r["Status"], r.get("Filter"), r.get("Expiration")) for r in stored["Rules"]]
    assert rules == [("expire-scratch", "Enabled", {"Prefix": "scratch/"}, {"Days": 3})], (
        f"the accepted PUT read back as {rules!r}"
    )
    assert "TransitionDefaultMinimumObjectSize" not in stored, (
        f"a directory bucket's lifecycle read carried {stored.get('TransitionDefaultMinimumObjectSize')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
