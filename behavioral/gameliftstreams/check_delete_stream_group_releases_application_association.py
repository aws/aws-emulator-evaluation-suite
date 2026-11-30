"""delete-stream-group-releases-application-association."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-stream-group-releases-application-association"
GROUP = "state"
SERVICES = ["gameliftstreams"]

_RUNTIME = {"Type": "UBUNTU", "Version": "22_04_LTS"}
_OBJECT = "game/run.sh"


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a stream group removes it from its default application's AssociatedStreamGroups, so a
    DeleteApplication the link refused before now succeeds; the dead group refuses UpdateStreamGroup.

    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/apireference/API_DeleteStreamGroup.html
    """
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-glsdel-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_tolerating(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key=_OBJECT, Body=b"#!/bin/sh\necho ok\n")
    ctx.on_cleanup(_tolerating(lambda: s3.delete_object(Bucket=bucket, Key=_OBJECT), "NoSuchKey"))

    app_arn = gls.create_application(
        Description=ctx.unique_name("sim2real-behav-glsdel-app-"),
        RuntimeEnvironment=_RUNTIME,
        ExecutablePath="run.sh",
        ApplicationSourceUri=f"s3://{bucket}/game",
        Tags={"sim2real": CHECK},
    )["Arn"]
    ctx.on_cleanup(lambda: _retire_application(gls, app_arn))
    processed = _settle_application(gls, app_arn)
    assert processed["Status"] == "READY", (
        f"application ended {processed['Status']!r} ({processed.get('StatusReason')!r})"
    )

    group_arn = gls.create_stream_group(
        Description=ctx.unique_name("sim2real-behav-glsdel-sg-"),
        StreamClass="gen4n_high",
        DefaultApplicationIdentifier=app_arn,
        LocationConfigurations=[{"LocationName": ctx.region, "MaximumCapacity": 2}],
        Tags={"sim2real": CHECK},
    )["Arn"]
    ctx.on_cleanup(lambda: _retire_group(gls, group_arn))
    group = _settle_group(gls, group_arn)
    assert group["Status"] == "ACTIVE", f"group ended {group['Status']!r} ({group.get('StatusReason')!r})"

    linked = gls.get_application(Identifier=app_arn).get("AssociatedStreamGroups", [])
    assert linked == [group_arn], f"the application must list its default group, got {linked!r}"

    # While linked, the application cannot be deleted. AWS leaves the quote after the group ARN open.
    code, message = _rejection(lambda: gls.delete_application(Identifier=app_arn))
    assert (code, _strip_id(message)) == (
        "ValidationException",
        f"Application '{app_arn}' has an active association with stream group '{group_arn}",
    ), f"unexpected answer to DeleteApplication while linked: {(code, message)!r}"

    gls.delete_stream_group(Identifier=group_arn)
    code, message = _until_missing(lambda: gls.get_stream_group(Identifier=group_arn))
    assert (code, _strip_id(message)) == ("ResourceNotFoundException", f"Resource '{group_arn}' does not exist"), (
        f"a deleted group must read as not found, got {(code, message)!r}"
    )
    code, message = _rejection(lambda: gls.update_stream_group(Identifier=group_arn, Description="after-delete"))
    assert (code, _strip_id(message)) == ("ResourceNotFoundException", f"Resource '{group_arn}' does not exist"), (
        f"UpdateStreamGroup on a deleted group must be refused as not found, got {(code, message)!r}"
    )

    _until_unlinked(gls, app_arn)

    gls.delete_application(Identifier=app_arn)
    code, message = _until_missing(lambda: gls.get_application(Identifier=app_arn))
    assert (code, _strip_id(message)) == ("ResourceNotFoundException", f"Resource '{app_arn}' does not exist"), (
        f"the released application must delete, got {(code, message)!r}"
    )


def _tolerating(action, *missing):
    def perform():
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return perform


def _rejection(call):
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, returning {reply!r}")


def _strip_id(message):
    """Each GameLift Streams error ends in ' (Internal ID: <uuid>)'; the rest is stable."""
    lead, found, rest = message.rpartition(" (Internal ID: ")
    assert found and rest.endswith(")"), f"no internal id suffix on {message!r}"
    return lead


def _until_missing(read, budget_s=1200.0):
    """Read until the resource answers not-found, and return that refusal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            current = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"still readable after {budget_s}s: status {current.get('Status')!r}")
        time.sleep(2.0)


def _until_unlinked(gls, arn, budget_s=300.0):
    """Read the application until its AssociatedStreamGroups list is empty."""
    deadline = time.monotonic() + budget_s
    while True:
        links = gls.get_application(Identifier=arn).get("AssociatedStreamGroups", [])
        if links == []:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted group must leave the application's links, still {links!r}")
        time.sleep(2.0)


def _settle_application(gls, arn, budget_s=600.0):
    deadline = time.monotonic() + budget_s
    while True:
        seen = gls.get_application(Identifier=arn)
        if seen["Status"] in ("READY", "ERROR"):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"application still {seen['Status']!r} after {budget_s}s")
        time.sleep(2.0)


def _settle_group(gls, arn, budget_s=900.0):
    deadline = time.monotonic() + budget_s
    while True:
        seen = gls.get_stream_group(Identifier=arn)
        if seen["Status"] not in ("ACTIVATING", "UPDATING_LOCATIONS"):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"stream group still {seen['Status']!r} after {budget_s}s")
        time.sleep(2.0)


def _retire_group(gls, arn):
    try:
        if gls.get_stream_group(Identifier=arn)["Status"] != "DELETING":
            _settle_group(gls, arn)
            gls.delete_stream_group(Identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until_missing(lambda: gls.get_stream_group(Identifier=arn))


def _retire_application(gls, arn):
    try:
        if gls.get_application(Identifier=arn)["Status"] != "DELETING":
            _settle_application(gls, arn)
            gls.delete_application(Identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until_missing(lambda: gls.get_application(Identifier=arn), 600.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
