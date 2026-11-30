"""directory-access-point-alias-writes-land-in-the-bucket-and-survive-its-delete."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-access-point-alias-writes-land-in-the-bucket-and-survive-its-delete"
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
_KEY = "inbound/through-access-point.bin"
_PAYLOAD = bytes(range(256)) * 16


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


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An object written through a directory bucket's access point alias is the bucket's object,
    byte for byte, and it stays in the bucket after the access point is deleted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-directory-buckets.html
    """
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    s3 = ctx.client("s3")
    s3control = ctx.client("s3control")
    base = ctx.unique_name("sim2real-dbalias-")
    bucket, zone = _make_directory_bucket(ctx, control, base)

    created = s3control.create_access_point(
        AccountId=ctx.account, Name=f"{base}--{zone}--xa-s3", Bucket=bucket
    )
    ap_name = f"{base}--{zone}--xa-s3"
    ctx.on_cleanup(_teardown(
        lambda: s3control.delete_access_point(AccountId=ctx.account, Name=ap_name),
        "NoSuchAccessPoint",
    ))
    alias = created["Alias"]

    s3.put_object(Bucket=alias, Key=_KEY, Body=_PAYLOAD)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=_KEY), "NoSuchBucket"))

    direct = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert direct == _PAYLOAD, (
        f"the bucket served {len(direct)} byte(s) for the key written through the alias, "
        f"expected the {len(_PAYLOAD)} written"
    )
    keys = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]
    assert keys == [_KEY], f"the bucket lists {keys!r}, expected only the key written via the alias"
    via_alias = s3.get_object(Bucket=alias, Key=_KEY)["Body"].read()
    assert via_alias == _PAYLOAD, f"the alias served {len(via_alias)} byte(s) before its delete"

    s3control.delete_access_point(AccountId=ctx.account, Name=ap_name)
    _wait_access_point_gone(s3control, ctx.account, ap_name, max(30.0, min(120.0, _time_left(ctx) / 3)))

    after = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert after == _PAYLOAD, (
        f"after the access point's delete the bucket served {len(after)} byte(s), "
        f"expected the {len(_PAYLOAD)} written"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
