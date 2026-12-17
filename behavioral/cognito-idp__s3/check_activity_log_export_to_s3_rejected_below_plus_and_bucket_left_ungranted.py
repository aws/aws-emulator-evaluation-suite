"""activity-log-export-to-s3-rejected-below-plus-and-bucket-left-ungranted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-log-export-to-s3-rejected-below-plus-and-bucket-left-ungranted"
GROUP = "log-export"
SERVICES = ["cognito-idp", "s3"]

_TAG_VALUE = "activity-log-export-tier"
_DELIVERY = "delivery.logs.amazonaws.com"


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of a call that must be refused; a success raises with what it returned."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {out!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove whatever log delivery wrote into the bucket, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _delivery_grants(s3, bucket: str) -> list:
    policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    return [s for s in policy.get("Statement", [])
            if (s.get("Principal") or {}).get("Service") == _DELIVERY]


def _until_granted(s3, bucket: str, budget_s: float = 60.0) -> list:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            grants = _delivery_grants(s3, bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucketPolicy":
                raise
            grants = []
        if grants:
            return grants
        if time.monotonic() > deadline:
            raise AssertionError(f"no {_DELIVERY} grant appeared on the bucket within {budget_s}s")
        time.sleep(2)


def _stays_without_policy(s3, bucket: str, window_s: float = 30.0) -> None:
    """Re-read the bucket policy across ``window_s``; each read must find no policy at all."""
    deadline = time.monotonic() + window_s
    while True:
        read = _refusal(lambda: s3.get_bucket_policy(Bucket=bucket))
        assert read == ("NoSuchBucketPolicy", "The bucket policy does not exist"), (
            f"after the refused export the bucket policy read {read!r}")
        if time.monotonic() > deadline:
            return
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An ESSENTIALS pool's userAuthEvents export to an S3 bucket is refused for its tier, stores
    nothing and writes no grant on the bucket; after the pool moves to PLUS the identical export is
    kept and the bucket's own policy grants log delivery write access."""
    idp = ctx.client("cognito-idp")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-actlog-")
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG_VALUE}]})

    # Created after the bucket, so the pool and its export go before the bucket does.
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-actlog-pool-"),
        UserPoolTier="ESSENTIALS", UserPoolTags={"sim2real": _TAG_VALUE},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    partition = pool["Arn"].split(":")[1]
    entry = {"EventSource": "userAuthEvents", "LogLevel": "INFO",
             "S3Configuration": {"BucketArn": f"arn:{partition}:s3:::{bucket}"}}

    def export():
        return idp.set_log_delivery_configuration(UserPoolId=pool_id, LogConfigurations=[entry])

    refused = _refusal(export)
    assert refused == ("FeatureUnavailableInTierException",
                       "The following feature is not available for the ESSENTIALS pricing tier "
                       "configured: Log Streaming"), f"the ESSENTIALS export answered {refused!r}"
    stored = idp.get_log_delivery_configuration(UserPoolId=pool_id)["LogDeliveryConfiguration"]
    assert stored.get("LogConfigurations", []) == [], (
        f"the refused export left a configuration behind: {stored.get('LogConfigurations')!r}")
    # A log delivery grant lands on the bucket asynchronously, so its absence is read over a window.
    _stays_without_policy(s3, bucket)

    idp.update_user_pool(UserPoolId=pool_id, UserPoolTier="PLUS")
    tier = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["UserPoolTier"]
    assert tier == "PLUS", f"the pool reads tier {tier!r} after the upgrade"

    kept = export()["LogDeliveryConfiguration"]["LogConfigurations"]
    assert kept == [entry], f"the PLUS export returned {kept!r}"
    stored = idp.get_log_delivery_configuration(UserPoolId=pool_id)["LogDeliveryConfiguration"]
    assert stored["LogConfigurations"] == [entry], (
        f"the pool reads back {stored['LogConfigurations']!r} after the accepted export")

    grants = _until_granted(s3, bucket)
    actions = {a for g in grants
               for a in ([g["Action"]] if isinstance(g["Action"], str) else g["Action"])}
    assert "s3:PutObject" in actions, f"the delivery grants allow {sorted(actions)!r}, not s3:PutObject"

    # Clear the export before the bucket is emptied and deleted.
    idp.set_log_delivery_configuration(UserPoolId=pool_id, LogConfigurations=[])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
