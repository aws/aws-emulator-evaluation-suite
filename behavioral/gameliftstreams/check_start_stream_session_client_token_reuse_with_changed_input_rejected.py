"""start-stream-session-client-token-reuse-with-changed-input-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-stream-session-client-token-reuse-with-changed-input-rejected"
GROUP = "idempotency"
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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _stable(message):
    """The message without the per-request "(Internal ID: ...)" suffix AWS appends."""
    head, sep, tail = message.rpartition(" (Internal ID: ")
    assert sep and tail.endswith(")"), f"message lacks its Internal ID suffix: {message!r}"
    return head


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
    bucket = ctx.unique_name("sim2real-behav-glsct-")
    # S3 refuses an explicit LocationConstraint naming us-east-1, its default Region.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="content/launch.sh", Body=b"#!/bin/sh\nsleep 1800\n")
    created = gls.create_application(
        Description=ctx.unique_name("sim2real-ct-app-"),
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
        Description=ctx.unique_name("sim2real-ct-sg-"),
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



@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartStreamSession replays a reused ClientToken with identical input as the same session,
    refuses it with changed input as a ConflictException, and creates nothing for the refusal.
    """
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")
    _, app_id = _ready_application(ctx, gls, s3)
    _, group = _active_group_with(ctx, gls, app_id)
    args = _session_args(group, app_id)
    token = uuid.uuid4().hex

    first = gls.start_stream_session(ClientToken=token, Description="sim2real-original", **args)
    arn = first["Arn"]
    ctx.on_cleanup(_teardown(lambda: _end_session(gls, group, arn, 40), _NOT_FOUND))
    _session_arn_shaped(ctx, group, arn)

    replay = gls.start_stream_session(ClientToken=token, Description="sim2real-original", **args)
    assert replay["Arn"] == arn, "the identical retry of the token minted a different session"

    got = _refusal(
        lambda: gls.start_stream_session(ClientToken=token, Description="sim2real-changed", **args)
    )
    expected = (
        "ConflictException",
        "'ClientToken' value has already been used with different request parameters",
    )
    assert (got[0], _stable(got[1])) == expected, f"changed input under a used token gave {got!r}"

    stored = gls.get_stream_session(Identifier=group, StreamSessionIdentifier=arn)
    assert stored["Description"] == "sim2real-original", (
        f"the refused call changed the session's Description to {stored['Description']!r}"
    )
    listed = _wait_for(
        lambda: {s["Arn"] for s in _sessions_of(gls, group)},
        lambda arns: arn in arns,
        "the session listed in its stream group",
        60,
    )
    assert listed == {arn}, f"the stream group lists {len(listed)} sessions, expected only the first"

    fresh = gls.start_stream_session(
        ClientToken=uuid.uuid4().hex, Description="sim2real-changed", **args
    )
    fresh_arn = fresh["Arn"]
    ctx.on_cleanup(_teardown(lambda: _end_session(gls, group, fresh_arn, 40), _NOT_FOUND))
    _session_arn_shaped(ctx, group, fresh_arn)
    assert fresh_arn != arn, "a new token returned the first session instead of a new one"
    read = gls.get_stream_session(Identifier=group, StreamSessionIdentifier=fresh_arn)
    assert read["Description"] == "sim2real-changed", (
        f"the session started under a new token reads Description {read['Description']!r}"
    )

    for session in (arn, fresh_arn):
        _placed(gls, group, session)
        ended = _end_session(gls, group, session, 240)
        assert ended["Status"] == "TERMINATED", f"a session ended {ended['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
