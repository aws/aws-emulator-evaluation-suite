"""update-application-log-bucket-without-write-policy-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-application-log-bucket-without-write-policy-rejected"
GROUP = "validation"
SERVICES = ["gameliftstreams"]

_ENV = {"Type": "UBUNTU", "Version": "22_04_LTS"}
_EXE = "app/go.sh"
_COLLECT = ["diagnostics/"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateApplication refuses a log output bucket whose policy does not let GameLift Streams write
    and stores nothing; once the documented bucket policy is attached, the identical update is stored.

    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/developerguide/applications.html
    """
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")

    source = _owned_bucket(ctx, s3, "sim2real-behav-glspol-src-")
    s3.put_object(Bucket=source, Key=_EXE, Body=b"#!/bin/sh\nexit 0\n")
    ctx.on_cleanup(_ignoring(lambda: s3.delete_object(Bucket=source, Key=_EXE), "NoSuchKey"))
    sink = _owned_bucket(ctx, s3, "sim2real-behav-glspol-log-")
    ctx.on_cleanup(lambda: _clear_objects(s3, sink))

    app_arn = gls.create_application(
        Description=ctx.unique_name("sim2real-behav-glspol-"),
        RuntimeEnvironment=_ENV,
        ExecutablePath="go.sh",
        ApplicationSourceUri=f"s3://{source}/app",
        Tags={"sim2real": CHECK},
    )["Arn"]
    ctx.on_cleanup(lambda: _discard_application(gls, app_arn))
    ready = _processed(gls, app_arn)
    assert ready["Status"] == "READY", f"application ended {ready['Status']!r} ({ready.get('StatusReason')!r})"

    target = f"s3://{sink}/streams"
    update = {"Identifier": app_arn, "ApplicationLogOutputUri": target, "ApplicationLogPaths": _COLLECT}

    # Break exactly one thing: the bucket exists but carries no policy for the service.
    code, message = _must_refuse(lambda: gls.update_application(**update))
    assert (code, _sans_internal_id(message)) == (
        "ValidationException",
        "The 'gameliftstreams.amazonaws.com' service does not have permission to perform "
        "s3:PutObject actions at the specified output URI",
    ), (
        f"unexpected refusal: {(code, message)!r}"
    )
    unchanged = gls.get_application(Identifier=app_arn)
    assert unchanged.get("ApplicationLogOutputUri", "") == "" and unchanged.get("ApplicationLogPaths", []) == [], (
        f"a refused update must store nothing, got uri {unchanged.get('ApplicationLogOutputUri')!r} "
        f"and paths {unchanged.get('ApplicationLogPaths')!r}"
    )

    # Restore: attach the documented policy, then send the identical update.
    s3.put_bucket_policy(Bucket=sink, Policy=_service_write_policy(sink, ctx.account))
    _accepted_after_policy(lambda: gls.update_application(**update))
    stored = gls.get_application(Identifier=app_arn)
    assert stored.get("ApplicationLogOutputUri", "").rstrip("/") == target, (
        f"the accepted update must store {target!r}, got {stored.get('ApplicationLogOutputUri')!r}"
    )
    assert stored.get("ApplicationLogPaths") == _COLLECT, (
        f"the accepted update must store {_COLLECT!r}, got {stored.get('ApplicationLogPaths')!r}"
    )


def _accepted_after_policy(call, attempts=8):
    """A new bucket policy takes a moment to apply, so the refusal it lifts is retried with backoff."""
    pause = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)


def _owned_bucket(ctx, s3, prefix):
    name = ctx.unique_name(prefix)
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_ignoring(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _clear_objects(s3, bucket):
    for _ in range(10):
        contents = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        if not contents:
            return
        for item in contents:
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    raise AssertionError(f"{bucket!r} still not empty after ten passes")


def _service_write_policy(bucket, account):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "AllowStreamsLogWrites",
            "Effect": "Allow",
            "Principal": {"Service": ["gameliftstreams.amazonaws.com"]},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    })


def _ignoring(fn, *not_found):
    def wrapped():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return wrapped


def _must_refuse(fn):
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was accepted: {got!r}")


def _sans_internal_id(message):
    """Remove the ' (Internal ID: <uuid>)' ending GameLift Streams adds to its errors."""
    kept, sep, end = message.rpartition(" (Internal ID: ")
    assert sep and end.endswith(")"), f"expected an internal id ending on {message!r}"
    return kept


def _processed(gls, arn, budget_s=600.0):
    deadline = time.monotonic() + budget_s
    while True:
        app = gls.get_application(Identifier=arn)
        if app["Status"] in ("READY", "ERROR"):
            return app
        if time.monotonic() > deadline:
            raise AssertionError(f"application still {app['Status']!r} after {budget_s}s")
        time.sleep(2.0)


def _discard_application(gls, arn, budget_s=600.0):
    try:
        if gls.get_application(Identifier=arn)["Status"] != "DELETING":
            _processed(gls, arn)
            gls.delete_application(Identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            gls.get_application(Identifier=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"application still readable {budget_s}s after its delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
