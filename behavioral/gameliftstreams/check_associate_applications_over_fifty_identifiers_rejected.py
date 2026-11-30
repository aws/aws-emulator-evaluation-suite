"""associate-applications-over-fifty-identifiers-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-applications-over-fifty-identifiers-rejected"
GROUP = "validation"
SERVICES = ["gameliftstreams"]

_LAUNCHER = b"#!/bin/sh\nsleep 1\n"
_APP_ID = re.compile(r"a-[A-Za-z0-9]{9}")
_GROUP_ID = re.compile(r"sg-[A-Za-z0-9]{9}")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises with what came back."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused, it returned {out!r}")


def _bound(ctx, budget_s):
    """``budget_s`` cut to what the runner leaves this check, less a margin to report in."""
    left = ctx.time_left()
    return budget_s if left is None else max(1.0, min(budget_s, left - 15.0))


def _wait_for(ctx, read, done, *, budget_s):
    """Poll ``read()`` until ``done(value)``; raise quoting the last value when the budget ends."""
    budget_s = _bound(ctx, budget_s)
    stop = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"no terminal state within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _gone(ctx, read, *, budget_s):
    """Poll ``read()`` until it answers ResourceNotFoundException."""
    budget_s = _bound(ctx, budget_s)
    stop = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"resource still readable after {budget_s:.0f}s of deletion")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _drop_bucket(s3, bucket):
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        for obj in listed:
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_application(ctx, gls, app_id):
    try:
        gls.delete_application(Identifier=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _gone(ctx, lambda: gls.get_application(Identifier=app_id), budget_s=40)


def _drop_stream_group(ctx, gls, group_id):
    try:
        gls.delete_stream_group(Identifier=group_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    # Deletion runs for minutes after it is accepted; the teardown confirms it was accepted.
    _wait_for(
        ctx,
        lambda: _status_or_gone(gls, group_id),
        lambda status: status in ("DELETING", None),
        budget_s=40,
    )


def _status_or_gone(gls, group_id):
    try:
        return gls.get_stream_group(Identifier=group_id)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateApplications refuses 51 application identifiers with ValidationException, accepts
    50 past validation, links nothing on either refusal, and links the one real application.
    """
    s3 = ctx.client("s3")
    gls = ctx.client("gameliftstreams")

    bucket = ctx.unique_name("sim2real-gls-limit-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_object(Bucket=bucket, Key="content/launch.sh", Body=_LAUNCHER)

    app = gls.create_application(
        Description=ctx.unique_name("sim2real-gls-limit-app-"),
        RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
        ExecutablePath="launch.sh",
        ApplicationSourceUri=f"s3://{bucket}/content/",
        Tags={"sim2real": CHECK},
    )
    app_id, app_arn = app["Id"], app["Arn"]
    ctx.on_cleanup(lambda: _drop_application(ctx, gls, app_id))
    assert _APP_ID.fullmatch(app_id), f"CreateApplication returned Id {app_id!r}"
    assert app_arn == f"arn:aws:gameliftstreams:{ctx.region}:{ctx.account}:application/{app_id}", (
        f"CreateApplication returned Arn {app_arn!r}"
    )

    group = gls.create_stream_group(
        Description=ctx.unique_name("sim2real-gls-limit-sg-"),
        StreamClass="gen6n_small",
        LocationConfigurations=[
            {"LocationName": ctx.region, "AlwaysOnCapacity": 0, "MaximumCapacity": 0}
        ],
        Tags={"sim2real": CHECK},
    )
    group_id, group_arn = group["Id"], group["Arn"]
    ctx.on_cleanup(lambda: _drop_stream_group(ctx, gls, group_id))
    assert _GROUP_ID.fullmatch(group_id), f"CreateStreamGroup returned Id {group_id!r}"
    assert group_arn == (
        f"arn:aws:gameliftstreams:{ctx.region}:{ctx.account}:streamgroup/{group_id}"
    ), f"CreateStreamGroup returned Arn {group_arn!r}"

    ready = _wait_for(
        ctx,
        lambda: gls.get_application(Identifier=app_id),
        lambda a: a["Status"] not in ("INITIALIZED", "PROCESSING"),
        budget_s=600,
    )
    assert ready["Status"] == "READY", f"application settled at {ready['Status']!r}, not READY"
    active = _wait_for(
        ctx,
        lambda: gls.get_stream_group(Identifier=group_id),
        lambda g: g["Status"] not in ("ACTIVATING", "UPDATING_LOCATIONS"),
        budget_s=600,
    )
    assert active["Status"] == "ACTIVE", f"stream group settled at {active['Status']!r}, not ACTIVE"

    # Ids of the shape asserted for the created application that name no application.
    absent = [f"a-0Q{n:07d}" for n in range(1, 51)]

    over = [app_id] + absent
    code, message = _refusal(
        lambda: gls.associate_applications(Identifier=group_id, ApplicationIdentifiers=over)
    )
    assert code == "ValidationException", f"51 identifiers answered {code!r}: {message!r}"
    listed = ", ".join(over)
    assert message == (
        f"1 validation error detected: Value '[{listed}]' at 'applicationIdentifiers' failed to "
        "satisfy constraint: Member must have length less than or equal to 50"
    ), f"51 identifiers: message was {message!r}"

    at_limit = [app_id] + absent[:49]
    code, message = _refusal(
        lambda: gls.associate_applications(Identifier=group_id, ApplicationIdentifiers=at_limit)
    )
    assert code == "ResourceNotFoundException", f"50 identifiers answered {code!r}: {message!r}"
    # The message ends in a per-request internal id; the rest names the first missing application.
    stated, _, internal = message.partition(" (Internal ID: ")
    assert stated == (
        f"Resource 'arn:aws:gameliftstreams:{ctx.region}:{ctx.account}:application/{absent[0]}' "
        "does not exist"
    ), f"50 identifiers: message was {message!r}"
    assert internal.endswith(")") and uuid.UUID(internal[:-1]), (
        f"50 identifiers: the message does not end in an internal id: {message!r}"
    )

    after_refusals = gls.get_stream_group(Identifier=group_id)
    assert after_refusals.get("AssociatedApplications", []) == [], (
        "a refused AssociateApplications linked applications: "
        f"{after_refusals.get('AssociatedApplications')!r}"
    )
    assert "DefaultApplication" not in after_refusals, (
        f"a refused request set a default application: {after_refusals['DefaultApplication']!r}"
    )
    app_after = gls.get_application(Identifier=app_id)
    assert app_after.get("AssociatedStreamGroups", []) == [], (
        "the application lists stream groups after refused requests: "
        f"{app_after.get('AssociatedStreamGroups')!r}"
    )

    linked = gls.associate_applications(Identifier=group_id, ApplicationIdentifiers=[app_id])
    assert linked["ApplicationArns"] == [app_arn], (
        f"the single-identifier request returned {linked['ApplicationArns']!r}"
    )
    reread = gls.get_stream_group(Identifier=group_id)
    assert reread.get("AssociatedApplications") == [app_arn], (
        f"the stream group lists {reread.get('AssociatedApplications')!r} after the link"
    )
    linked_app = gls.get_application(Identifier=app_id)
    assert linked_app.get("AssociatedStreamGroups") == [group_arn], (
        f"the application lists {linked_app.get('AssociatedStreamGroups')!r} after the link"
    )

    # The first linked application becomes the group's default, which only deleting the
    # stream group releases; deletion runs here so the application can be deleted after it.
    gls.delete_stream_group(Identifier=group_id)
    _gone(ctx, lambda: gls.get_stream_group(Identifier=group_id), budget_s=900)
    released = gls.get_application(Identifier=app_id)
    assert released.get("AssociatedStreamGroups", []) == [], (
        "the application still lists stream groups once its group is deleted: "
        f"{released.get('AssociatedStreamGroups')!r}"
    )
    gls.delete_application(Identifier=app_id)
    _gone(ctx, lambda: gls.get_application(Identifier=app_id), budget_s=300)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
