"""terminated-stream-session-reports-api-terminated-and-leaves-active-listing."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminated-stream-session-reports-api-terminated-and-leaves-active-listing"
GROUP = "session-lifecycle"
SERVICES = ["gameliftstreams"]

_NOT_FOUND = "ResourceNotFoundException"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped(value, pattern, what):
    """Assert a server-minted identifier has its documented form before it is used."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} {value!r} does not match {pattern}"
    )


def _session_arn_shaped(ctx, group, arn):
    _shaped(
        arn,
        rf"arn:aws:gameliftstreams:{re.escape(ctx.region)}:\d{{12}}:streamsession/{group}/[A-Za-z0-9]+",
        "the stream session ARN",
    )


def _wait_for(read, done, what, budget_s, pause_s=2.0):
    end = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(pause_s)


def _empty_bucket_then_delete(s3, bucket):
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    if listed:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]})
    s3.delete_bucket(Bucket=bucket)


def _delete_application_until_gone(gls, app_id):
    gls.delete_application(Identifier=app_id)
    end = time.monotonic() + 40
    while True:
        try:
            gls.get_application(Identifier=app_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _NOT_FOUND:
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("application still readable 40s after DeleteApplication")
        time.sleep(2)


def _end_session(gls, group, session_arn, budget_s):
    """Terminate a session once it has left ACTIVATING, a status AWS refuses to terminate in."""
    def read():
        return gls.get_stream_session(Identifier=group, StreamSessionIdentifier=session_arn)

    now = _wait_for(read, lambda s: s["Status"] != "ACTIVATING", "session placed", budget_s)
    if now["Status"] in ("TERMINATED", "ERROR"):
        return now
    gls.terminate_stream_session(Identifier=group, StreamSessionIdentifier=session_arn)
    return _wait_for(
        read, lambda s: s["Status"] in ("TERMINATED", "ERROR"), "session TERMINATED", budget_s
    )


def _placed(gls, group, session_arn):
    """Wait for a started session to be placed on capacity and assert it is ACTIVE."""
    seen = _wait_for(
        lambda: gls.get_stream_session(Identifier=group, StreamSessionIdentifier=session_arn),
        lambda s: s["Status"] in ("ACTIVE", "ERROR", "TERMINATED"),
        "session ACTIVE",
        300,
    )
    assert seen["Status"] == "ACTIVE", (
        f"a started session ended {seen['Status']!r} ({seen.get('StatusReason')!r})"
    )
    return seen


def _ready_application(ctx, gls, s3):
    bucket = ctx.unique_name("sim2real-behav-glsat-")
    # S3 refuses an explicit LocationConstraint naming us-east-1, its default Region.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="content/launch.sh", Body=b"#!/bin/sh\nsleep 1800\n")
    created = gls.create_application(
        Description=ctx.unique_name("sim2real-at-app-"),
        RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
        ExecutablePath="launch.sh",
        ApplicationSourceUri=f"s3://{bucket}/content/",
        Tags={"sim2real": CHECK},
    )
    app_id = created["Id"]
    ctx.on_cleanup(_teardown(lambda: _delete_application_until_gone(gls, app_id), _NOT_FOUND))
    _shaped(app_id, r"a-[A-Za-z0-9]{9}", "the application id")
    _shaped(
        created["Arn"],
        rf"arn:aws:gameliftstreams:{re.escape(ctx.region)}:\d{{12}}:application/{app_id}",
        "the application ARN",
    )
    app = _wait_for(
        lambda: gls.get_application(Identifier=app_id),
        lambda a: a["Status"] in ("READY", "ERROR"),
        "application READY",
        600,
    )
    assert app["Status"] == "READY", f"application ended {app['Status']!r}: {app.get('StatusReason')!r}"
    return created["Arn"], app_id


def _active_group_with(ctx, gls, app_id):
    """A gen6n_small stream group in the run Region, ACTIVE, with ``app_id`` replicated to it."""
    made = gls.create_stream_group(
        Description=ctx.unique_name("sim2real-at-sg-"),
        StreamClass="gen6n_small",
        LocationConfigurations=[{"LocationName": ctx.region, "MaximumCapacity": 12}],
        Tags={"sim2real": CHECK},
    )
    group = made["Id"]
    ctx.on_cleanup(_teardown(lambda: gls.delete_stream_group(Identifier=group), _NOT_FOUND))
    _shaped(group, r"sg-[A-Za-z0-9]{9}", "the stream group id")
    _shaped(
        made["Arn"],
        rf"arn:aws:gameliftstreams:{re.escape(ctx.region)}:\d{{12}}:streamgroup/{group}",
        "the stream group ARN",
    )
    active = _wait_for(
        lambda: gls.get_stream_group(Identifier=group),
        lambda g: g["Status"] in ("ACTIVE", "ACTIVE_WITH_ERRORS", "ERROR"),
        "stream group ACTIVE",
        900,
    )
    assert active["Status"] == "ACTIVE", f"stream group ended {active['Status']!r}"
    gls.associate_applications(Identifier=group, ApplicationIdentifiers=[app_id])
    ctx.on_cleanup(_teardown(
        lambda: gls.disassociate_applications(Identifier=group, ApplicationIdentifiers=[app_id]),
        _NOT_FOUND,
    ))
    _wait_for(
        lambda: gls.get_application(Identifier=app_id),
        lambda a: any(
            r.get("Location") == ctx.region and r.get("Status") == "COMPLETED"
            for r in a.get("ReplicationStatuses", [])
        ),
        "application replicated to the stream group",
        600,
    )
    return made["Arn"], group


def _sessions_of(gls, group, **filters):
    found = []
    kwargs = dict(Identifier=group, **filters)
    while True:
        page = gls.list_stream_sessions(**kwargs)
        found.extend(page.get("Items", []))
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


def _session_args(group, app_id):
    return dict(
        Identifier=group,
        ApplicationIdentifier=app_id,
        Protocol="WebRTC",
        SignalRequest="NO_CLIENT_CONNECTION",
        ConnectionTimeoutSeconds=600,
        SessionLengthSeconds=900,
    )



def _account_sessions(gls, status):
    found = []
    kwargs = {"Status": status}
    while True:
        page = gls.list_stream_sessions_by_account(**kwargs)
        found.extend(page.get("Items", []))
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A session started without a client waits ACTIVE in the account-wide listing; once terminated
    it reads TERMINATED with reason apiTerminated, leaves the ACTIVE listing, and stays ended.
    """
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")
    app_arn, app_id = _ready_application(ctx, gls, s3)
    _, group = _active_group_with(ctx, gls, app_id)

    started = gls.start_stream_session(
        ClientToken=uuid.uuid4().hex, Description="sim2real-api-end", UserId="sim2real-player",
        **_session_args(group, app_id),
    )
    arn = started["Arn"]
    ctx.on_cleanup(_teardown(lambda: _end_session(gls, group, arn, 40), _NOT_FOUND))
    _session_arn_shaped(ctx, group, arn)
    _placed(gls, group, arn)

    mine = _wait_for(
        lambda: [s for s in _account_sessions(gls, "ACTIVE") if s["Arn"] == arn],
        lambda hits: len(hits) == 1,
        "the session in the account's ACTIVE listing",
        60,
    )[0]
    assert (mine["ApplicationArn"], mine["UserId"], mine["Location"]) == (
        app_arn, "sim2real-player", ctx.region
    ), f"the account listing summarises the session as {mine!r}"

    ended = _end_session(gls, group, arn, 240)
    assert (ended["Status"], ended.get("StatusReason")) == ("TERMINATED", "apiTerminated"), (
        f"TerminateStreamSession left the session {ended['Status']!r}/{ended.get('StatusReason')!r}"
    )
    _wait_for(
        lambda: [s for s in _account_sessions(gls, "ACTIVE") if s["Arn"] == arn],
        lambda hits: hits == [],
        "the session gone from the account's ACTIVE listing",
        60,
    )
    in_group = _wait_for(
        lambda: [s for s in _sessions_of(gls, group, Status="TERMINATED") if s["Arn"] == arn],
        lambda hits: len(hits) == 1,
        "the session in its group's TERMINATED listing",
        60,
    )[0]
    assert in_group.get("StatusReason") == "apiTerminated", (
        f"the group listing reports reason {in_group.get('StatusReason')!r}"
    )

    gls.terminate_stream_session(Identifier=group, StreamSessionIdentifier=arn)
    again = gls.get_stream_session(Identifier=group, StreamSessionIdentifier=arn)
    assert (again["Status"], again.get("StatusReason")) == ("TERMINATED", "apiTerminated"), (
        f"a second terminate moved the session to {again['Status']!r}/{again.get('StatusReason')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
