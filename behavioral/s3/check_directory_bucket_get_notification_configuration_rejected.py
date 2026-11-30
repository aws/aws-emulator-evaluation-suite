"""directory-bucket-get-notification-configuration-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-get-notification-configuration-rejected"
GROUP = "directory-bucket-event-notifications"
SERVICES = ["s3"]

# Zone ids that host S3 Express One Zone, per Region; the first one that accepts the bucket is used.
_EXPRESS_ZONES = {
    "us-west-2": ["usw2-az1", "usw2-az3", "usw2-az4"],
    "us-east-1": ["use1-az4", "use1-az5", "use1-az6"],
    "us-east-2": ["use2-az1", "use2-az2"],
    "eu-west-1": ["euw1-az1", "euw1-az3"],
    "ap-northeast-1": ["apne1-az1", "apne1-az4"],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message, HTTP status) of the ClientError ``fn`` raises; success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return err.get("Code"), err.get("Message"), status
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _make_directory_bucket(ctx, s3, base):
    """Create a directory bucket in the first zone that takes it and register its delete."""
    zones = _EXPRESS_ZONES.get(ctx.region)
    assert zones, f"no S3 Express zone ids listed for Region {ctx.region!r}"
    refusals = []
    for zone in zones:
        bucket = f"{base}--{zone}--x-s3"
        try:
            s3.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
                },
            )
        except ClientError as exc:
            refusals.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
        return bucket
    raise AssertionError(f"no zone accepted the directory bucket: {refusals!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetBucketNotificationConfiguration is refused on a directory bucket that exists, while the
    same read on a general purpose bucket answers an empty configuration.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketNotificationConfiguration.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-differences.html
    """
    s3 = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))

    general = ctx.unique_name("sim2real-gpnc-")
    params = {"Bucket": general}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=general), "NoSuchBucket"))

    control = s3.get_bucket_notification_configuration(Bucket=general)
    configured = sorted(k for k in control if k != "ResponseMetadata")
    assert configured == [], f"a new general purpose bucket read back notifications {configured!r}"

    directory = _make_directory_bucket(ctx, s3, ctx.unique_name("sim2real-dbnc-"))
    present = s3.head_bucket(Bucket=directory)["ResponseMetadata"]["HTTPStatusCode"]
    assert present == 200, f"HeadBucket on the new directory bucket answered {present!r}"

    code, message, status = _refusal(
        lambda: s3.get_bucket_notification_configuration(Bucket=directory)
    )
    assert (code, message) == (
        "MethodNotAllowed", "The specified method is not allowed against this resource."
    ), f"GetBucketNotificationConfiguration on a directory bucket answered {(code, message)!r}"
    assert status == 405, f"the refused read answered HTTP {status!r}, expected 405"

    again = s3.head_bucket(Bucket=directory)["ResponseMetadata"]["HTTPStatusCode"]
    assert again == 200, f"after the refused read HeadBucket answered {again!r}, expected 200"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
