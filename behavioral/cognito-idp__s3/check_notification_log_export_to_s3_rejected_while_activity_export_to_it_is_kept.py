"""notification-log-export-to-s3-rejected-while-activity-export-to-it-is-kept."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "notification-log-export-to-s3-rejected-while-activity-export-to-it-is-kept"
GROUP = "log-export"
SERVICES = ["cognito-idp", "s3"]

_TAG_VALUE = "notification-log-export-s3"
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


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object log delivery may have written, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _grant_actions(s3, bucket: str, budget_s: float = 60.0) -> set:
    """The actions the bucket's policy grants log delivery, polled until a grant is there."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            doc = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucketPolicy":
                raise
            doc = {}
        actions = set()
        for stmt in doc.get("Statement", []):
            if (stmt.get("Principal") or {}).get("Service") == _DELIVERY:
                act = stmt["Action"]
                actions.update([act] if isinstance(act, str) else act)
        if actions:
            return actions
        if time.monotonic() > deadline:
            raise AssertionError(f"the bucket policy granted {_DELIVERY} nothing in {budget_s}s")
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
    """A PLUS pool refuses to export userNotification logs to an S3 bucket, storing nothing and
    granting nothing on the bucket, while a userAuthEvents export to that same bucket is kept and
    the bucket's policy then grants log delivery write access."""
    idp = ctx.client("cognito-idp")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-notes3-")
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG_VALUE}]})

    # The pool is created after the bucket, so its teardown runs first.
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-notes3-pool-"),
        UserPoolTier="PLUS", UserPoolTags={"sim2real": _TAG_VALUE},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    destination = {"BucketArn": f"arn:{pool['Arn'].split(':')[1]}:s3:::{bucket}"}

    notification = {"EventSource": "userNotification", "LogLevel": "ERROR",
                    "S3Configuration": destination}
    refused = _refusal(lambda: idp.set_log_delivery_configuration(
        UserPoolId=pool_id, LogConfigurations=[notification]))
    assert refused == ("InvalidParameterException",
                       "Request validation Failed. Following event sources have an invalid info "
                       "destinations: [userNotification]."), (
        f"the userNotification export to S3 answered {refused!r}")
    stored = idp.get_log_delivery_configuration(UserPoolId=pool_id)["LogDeliveryConfiguration"]
    assert stored.get("LogConfigurations", []) == [], (
        f"the refused export left a configuration behind: {stored.get('LogConfigurations')!r}")
    # A log delivery grant lands on the bucket asynchronously, so its absence is read over a window.
    _stays_without_policy(s3, bucket)

    activity = {"EventSource": "userAuthEvents", "LogLevel": "INFO", "S3Configuration": destination}
    kept = idp.set_log_delivery_configuration(
        UserPoolId=pool_id, LogConfigurations=[activity])["LogDeliveryConfiguration"]
    assert kept["LogConfigurations"] == [activity], (
        f"the userAuthEvents export returned {kept['LogConfigurations']!r}")
    stored = idp.get_log_delivery_configuration(UserPoolId=pool_id)["LogDeliveryConfiguration"]
    assert stored["LogConfigurations"] == [activity], (
        f"the pool reads back {stored['LogConfigurations']!r} after the accepted export")
    actions = _grant_actions(s3, bucket)
    assert "s3:PutObject" in actions, f"log delivery is granted {sorted(actions)!r}, not s3:PutObject"

    # Clear the export before the bucket is emptied and deleted.
    idp.set_log_delivery_configuration(UserPoolId=pool_id, LogConfigurations=[])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
