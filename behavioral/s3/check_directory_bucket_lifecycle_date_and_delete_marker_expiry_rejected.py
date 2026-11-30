"""directory-bucket-lifecycle-date-and-delete-marker-expiry-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'directory-bucket-lifecycle-date-and-delete-marker-expiry-rejected'
GROUP = 'lifecycle'
SERVICES = ['s3']


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _rejection(fn):
    """Return (code, message) for the ClientError ``fn`` raises; success is an AssertionError."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the lifecycle put should be refused, it returned {reply!r}")


def _unless_gone(undo, *gone):
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return go


def _converge(ctx, client, bucket, want):
    """Re-read the bucket's lifecycle rules until they equal ``want``; raise when the window ends."""
    until = time.monotonic() + max(15.0, min(90.0, _time_left(ctx) - 30))
    while True:
        try:
            have = client.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
        except ClientError as exc:
            have = exc.response["Error"]["Code"]
        if have == want:
            return
        if time.monotonic() > until:
            raise AssertionError(f"bucket {bucket} lifecycle read {have!r}, expected {want!r}")
        time.sleep(2)


def _zonal_bucket(ctx, control, stem):
    """Create a directory bucket in the first of the Region's zone IDs that S3 accepts one in."""
    zone_ids = sorted(z["ZoneId"] for z in ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                 {"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    declined = []
    for zone in zone_ids:
        name = f"{stem}--{zone}--x-s3"
        try:
            control.create_bucket(Bucket=name, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone},
                "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
            })
        except ClientError as exc:
            declined.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(_unless_gone(lambda: control.delete_bucket(Bucket=name), "NoSuchBucket"))
        return name
    raise AssertionError(f"no zone of {ctx.region} took a directory bucket: {declined!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A directory bucket's lifecycle expires objects by Days only: an Expiration by Date or by
    ExpiredObjectDeleteMarker is refused and leaves the Days rule stored, while a general purpose
    bucket stores both of those rules.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_LifecycleExpiration.html
    """
    s3 = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))

    def rules(target, *rs):
        return s3.put_bucket_lifecycle_configuration(
            Bucket=target, LifecycleConfiguration={"Rules": list(rs)})

    def rule(rid, expiration):
        return {"ID": rid, "Status": "Enabled", "Filter": {"Prefix": "tmp/"},
                "Expiration": expiration}

    midnight = datetime.datetime.combine(
        datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=60),
        datetime.time(0), tzinfo=datetime.timezone.utc,
    )
    by_date = rule("by-date", {"Date": midnight})
    by_marker = rule("by-marker", {"ExpiredObjectDeleteMarker": True})

    # A general purpose bucket stores the same two expirations the directory bucket refuses.
    general = ctx.unique_name("sim2real-dblc-gp-")
    made = {"Bucket": general}
    if ctx.region != "us-east-1":
        made["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**made)
    ctx.on_cleanup(_unless_gone(lambda: s3.delete_bucket(Bucket=general), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=general, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    rules(general, by_date)
    _converge(ctx, s3, general, [by_date])
    rules(general, by_marker)
    _converge(ctx, s3, general, [by_marker])

    bucket = _zonal_bucket(ctx, s3, ctx.unique_name("sim2real-dblc-"))
    by_days = rule("by-days", {"Days": 7})
    rules(bucket, by_days)
    _converge(ctx, s3, bucket, [by_days])

    code, message = _rejection(lambda: rules(bucket, by_date))
    assert (code, message) == (
        "NotImplemented",
        "Expiration based on Date is not supported in S3 Express lifecycle configurations.",
    ), (
        f"an Expiration by Date on a directory bucket gave {(code, message)!r}"
    )
    _converge(ctx, s3, bucket, [by_days])

    code, message = _rejection(lambda: rules(bucket, by_marker))
    assert (code, message) == (
        "NotImplemented",
        "Noncurrent version and delete marker expiration rules are not supported in S3 Express "
        "lifecycle configurations.",
    ), (
        f"an Expiration by ExpiredObjectDeleteMarker on a directory bucket gave {(code, message)!r}"
    )
    _converge(ctx, s3, bucket, [by_days])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
