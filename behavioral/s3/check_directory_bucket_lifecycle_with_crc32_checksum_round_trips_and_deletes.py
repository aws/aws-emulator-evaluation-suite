"""directory-bucket-lifecycle-with-crc32-checksum-round-trips-and-deletes."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-lifecycle-with-crc32-checksum-round-trips-and-deletes"
GROUP = "lifecycle"
SERVICES = ["s3"]

# Availability Zone IDs (not names) that host S3 Express One Zone; IDs are the same in every account.
_EXPRESS_ZONE = {
    "us-east-1": "use1-az4",
    "us-east-2": "use2-az1",
    "us-west-2": "usw2-az3",
    "eu-west-1": "euw1-az1",
    "ap-northeast-1": "apne1-az4",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the read to be refused, but it succeeded: {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A directory bucket stores an expiration lifecycle sent with a CRC32 request checksum and
    returns it rule for rule; once deleted, the read is refused NoSuchLifecycleConfiguration.
    """
    zone = _EXPRESS_ZONE.get(ctx.region)
    assert zone, f"no S3 Express One Zone Availability Zone ID is listed for {ctx.region!r}"
    s3 = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    bucket = f"{ctx.unique_name('sim2real-dblc-')}--{zone}--x-s3"
    s3.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))

    rules = [
        {"ID": "expire-staging", "Status": "Enabled", "Filter": {"Prefix": "staging/"},
         "Expiration": {"Days": 3}},
        {"ID": "abort-stalled-uploads", "Status": "Enabled", "Filter": {"Prefix": ""},
         "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 1}},
    ]
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, ChecksumAlgorithm="CRC32", LifecycleConfiguration={"Rules": rules}
    )
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket_lifecycle(Bucket=b), "NoSuchBucket"))

    stored = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    sent = sorted(rules, key=lambda r: r["ID"])
    got_rules = sorted(stored, key=lambda r: r.get("ID", ""))
    assert got_rules == sent, f"the directory bucket stored {got_rules!r}, expected {sent!r}"

    s3.delete_bucket_lifecycle(Bucket=bucket)
    got = _error(lambda: s3.get_bucket_lifecycle_configuration(Bucket=bucket))
    gone = ("NoSuchLifecycleConfiguration", "The bucket lifecycle configuration does not exist")
    assert got == gone, f"reading the deleted lifecycle answered {got!r}, expected {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
