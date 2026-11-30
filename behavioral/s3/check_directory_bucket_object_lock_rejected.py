"""directory-bucket-object-lock-rejected."""
from __future__ import annotations

import datetime

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'directory-bucket-object-lock-rejected'
GROUP = 'object-lock'
SERVICES = ['s3']


def _denial(fn):
    """(code, message) of the refusal; a call that goes through raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call went through but should be refused: {out!r}")


def _guarded(undo, *absent_codes):
    def runner():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent_codes:
                return
            raise
    return runner


def _directory_bucket(ctx, control, stem):
    """A directory bucket in the first available zone ID of the Region that S3 accepts it in."""
    listed = ctx.client("ec2").describe_availability_zones(Filters=[
        {"Name": "zone-type", "Values": ["availability-zone"]},
        {"Name": "state", "Values": ["available"]},
    ])["AvailabilityZones"]
    turned_down = []
    for zone in sorted(z["ZoneId"] for z in listed):
        name = f"{stem}--{zone}--x-s3"
        try:
            control.create_bucket(Bucket=name, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone},
                "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
            })
        except ClientError as exc:
            turned_down.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(_guarded(lambda: control.delete_bucket(Bucket=name), "NoSuchBucket"))
        return name
    raise AssertionError(f"every zone of {ctx.region} turned the directory bucket down: "
                         f"{turned_down!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A directory bucket refuses Object Lock: reading or putting its lock configuration is
    refused, a later upload carries no retention, and a locked upload stores nothing, while a
    lock-enabled general purpose bucket reports Enabled.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObjectLockConfiguration.html
    """
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    s3 = ctx.client("s3")

    general = ctx.unique_name("sim2real-dblock-gp-")
    create = {"Bucket": general, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_guarded(lambda: s3.delete_bucket(Bucket=general), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=general, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    lock = s3.get_object_lock_configuration(Bucket=general)["ObjectLockConfiguration"]
    assert lock.get("ObjectLockEnabled") == "Enabled", (
        f"a bucket created with Object Lock reported {lock!r}"
    )

    directory = _directory_bucket(ctx, control, ctx.unique_name("sim2real-dblock-"))

    code, message = _denial(lambda: control.get_object_lock_configuration(Bucket=directory))
    assert (code, message) == ("NotImplemented", "This bucket does not support Object Locks."), (
        f"reading a directory bucket's Object Lock configuration gave {(code, message)!r}"
    )
    code, message = _denial(lambda: control.put_object_lock_configuration(
        Bucket=directory,
        ObjectLockConfiguration={"ObjectLockEnabled": "Enabled", "Rule": {
            "DefaultRetention": {"Mode": "GOVERNANCE", "Days": 1}}},
    ))
    assert (code, message) == ("NotImplemented", "This bucket does not support Object Locks."), (
        f"setting a directory bucket's Object Lock configuration gave {(code, message)!r}"
    )

    # Had the refused default retention been stored, this upload would carry its mode and date.
    plain = "plain.txt"
    s3.put_object(Bucket=directory, Key=plain, Body=b"unlocked")
    ctx.on_cleanup(_guarded(lambda: s3.delete_object(Bucket=directory, Key=plain), "NoSuchKey"))
    body = s3.get_object(Bucket=directory, Key=plain)["Body"].read()
    assert body == b"unlocked", f"the unlocked object read back as {body!r}"
    head = s3.head_object(Bucket=directory, Key=plain)
    retention = {k: head[k] for k in ("ObjectLockMode", "ObjectLockRetainUntilDate") if k in head}
    assert retention == {}, f"an upload after the refused lock configuration carried {retention!r}"

    locked = "locked.txt"
    until = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)
    ctx.on_cleanup(_guarded(lambda: s3.delete_object(Bucket=directory, Key=locked), "NoSuchKey"))
    code, message = _denial(lambda: s3.put_object(
        Bucket=directory, Key=locked, Body=b"locked",
        ObjectLockMode="GOVERNANCE", ObjectLockRetainUntilDate=until,
    ))
    assert (code, message) == ("NotImplemented", "This bucket does not support Object Locks."), (
        f"an upload carrying Object Lock retention to a directory bucket gave {(code, message)!r}"
    )
    keys = [o["Key"] for o in s3.list_objects_v2(Bucket=directory).get("Contents", [])]
    assert keys == [plain], f"the directory bucket holds {keys!r} after the refused upload"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
