"""directory-bucket-delete-rejected-while-access-point-attached."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-delete-rejected-while-access-point-attached"
GROUP = "directory-bucket-access-points"
SERVICES = ["s3", "s3control"]

# Zone ids that host S3 Express One Zone, per Region; the first one that accepts the bucket is used.
_EXPRESS_ZONES = {
    "us-west-2": ["usw2-az1", "usw2-az3", "usw2-az4"],
    "us-east-1": ["use1-az4", "use1-az5", "use1-az6"],
    "us-east-2": ["use2-az1", "use2-az2"],
    "eu-west-1": ["euw1-az1", "euw1-az3"],
    "ap-northeast-1": ["apne1-az1", "apne1-az4"],
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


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
    """Create a directory bucket in the first zone that takes it; returns (bucket, zone id)."""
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
        return bucket, zone
    raise AssertionError(f"no zone accepted the directory bucket: {refusals!r}")


def _wait_access_point_gone(s3control, account, name, budget_s):
    """Poll GetAccessPoint until it answers NoSuchAccessPoint; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            s3control.get_access_point(AccountId=account, Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchAccessPoint":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"access point still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteBucket on an empty directory bucket is refused while an access point is attached,
    the bucket survives, and the identical delete succeeds once the access point is deleted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-delete.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-directory-buckets-delete.html
    """
    s3 = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    s3control = ctx.client("s3control")
    base = ctx.unique_name("sim2real-dbap-")
    bucket, zone = _make_directory_bucket(ctx, s3, base)

    ap_name = f"{base}--{zone}--xa-s3"
    s3control.create_access_point(AccountId=ctx.account, Name=ap_name, Bucket=bucket)
    ctx.on_cleanup(_teardown(
        lambda: s3control.delete_access_point(AccountId=ctx.account, Name=ap_name),
        "NoSuchAccessPoint",
    ))

    attached = s3control.get_access_point(AccountId=ctx.account, Name=ap_name)
    assert attached.get("Bucket") == bucket, (
        f"the access point reads back bound to {attached.get('Bucket')!r}, not the directory bucket"
    )
    listed = s3.list_objects_v2(Bucket=bucket)
    assert listed.get("KeyCount") == 0, f"the new directory bucket is not empty: {listed!r}"

    code, message, status = _refusal(lambda: s3.delete_bucket(Bucket=bucket))
    assert (code, message) == (
        "BucketHasAccessPointsAttached", "Bucket has access points attached and cannot be deleted."
    ), f"DeleteBucket with an attached access point answered {(code, message)!r}"
    assert status == 400, f"the refused DeleteBucket answered HTTP {status!r}, expected 400"

    still = s3.head_bucket(Bucket=bucket)["ResponseMetadata"]["HTTPStatusCode"]
    assert still == 200, f"the refused delete left HeadBucket answering {still!r}, expected 200"

    s3control.delete_access_point(AccountId=ctx.account, Name=ap_name)
    _wait_access_point_gone(s3control, ctx.account, ap_name, max(30.0, min(120.0, _time_left(ctx) / 3)))

    s3.delete_bucket(Bucket=bucket)
    gone = _refusal(lambda: s3.head_bucket(Bucket=bucket))
    assert gone[0] == "404" and gone[2] == 404, (
        f"HeadBucket after the delete answered {gone!r}, expected a 404"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
