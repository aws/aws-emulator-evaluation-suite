"""list-stream-sessions-shows-started-then-terminated-session."""
from __future__ import annotations

import asyncio
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "list-stream-sessions-shows-started-then-terminated-session"
GROUP = "pagination"
SERVICES = ["gameliftstreams"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListStreamSessions lists a session just started with its application, location and protocol;
    the ACTIVE filter returns it while it is active, and once it is terminated the TERMINATED
    filter returns it and the ACTIVE filter does not.

    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/apireference/API_ListStreamSessions.html
    """
    try:
        import aiortc  # noqa: F401
    except ImportError as exc:
        raise RequiredToolMissing(["aiortc"]) from exc

    gl = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")

    app_arn = _ready_application(ctx, gl, s3)
    group_arn = _active_stream_group(ctx, gl)
    gl.associate_applications(Identifier=group_arn, ApplicationIdentifiers=[app_arn])
    ctx.on_cleanup(lambda: _disassociate(gl, group_arn, app_arn))

    session_arn = asyncio.run(_start_session(gl, group_arn, app_arn))
    ctx.on_cleanup(lambda: _terminate(gl, group_arn, session_arn))

    listed = _poll(
        lambda: _listed(gl, group_arn, session_arn),
        lambda entry: entry is not None,
        60.0,
        "the started session to appear in ListStreamSessions",
    )
    summary = (listed["ApplicationArn"], listed["Location"], listed["Protocol"])
    assert summary == (app_arn, ctx.region, "WebRTC"), (
        f"expected the listed session to carry (its application, {ctx.region!r}, 'WebRTC'), "
        f"got location {listed['Location']!r}, protocol {listed['Protocol']!r}, "
        f"application matches: {listed['ApplicationArn'] == app_arn}"
    )

    _wait_session_settled(gl, group_arn, session_arn)
    # The ACTIVE filter must list the session while it is active, so its later absence means something.
    active = _poll(
        lambda: _listed(gl, group_arn, session_arn, status="ACTIVE"),
        lambda entry: entry is not None,
        60.0,
        "the active session to appear under the ACTIVE filter",
    )
    assert active["Status"] == "ACTIVE", f"ACTIVE filter returned status {active['Status']!r}"
    _terminate(gl, group_arn, session_arn, budget_s=180.0)

    # TERMINATED is final, so once the filter shows the session the ACTIVE filter never can again.
    ended = _poll(
        lambda: _listed(gl, group_arn, session_arn, status="TERMINATED"),
        lambda entry: entry is not None,
        60.0,
        "the terminated session to appear under the TERMINATED filter",
    )
    assert ended["Status"] == "TERMINATED", f"TERMINATED filter returned status {ended['Status']!r}"
    still_active = _listed(gl, group_arn, session_arn, status="ACTIVE")
    assert still_active is None, f"ACTIVE filter still lists the terminated session as {still_active['Status']!r}"
    _disassociate(gl, group_arn, app_arn)


def _listed(gl, group_arn, arn, status=None):
    """The ListStreamSessions entry for arn across every page, optionally filtered by status."""
    params = {"Identifier": group_arn}
    if status:
        params["Status"] = status
    for page in gl.get_paginator("list_stream_sessions").paginate(**params):
        for item in page["Items"]:
            if item["Arn"] == arn:
                return item
    return None


async def _start_session(gl, group_arn, app_arn):
    """Start a WebRTC session from a receive-only offer whose ICE gathering has finished."""
    from aiortc import RTCConfiguration, RTCPeerConnection

    peer = RTCPeerConnection(RTCConfiguration(iceServers=[]))
    try:
        peer.createDataChannel("input")
        peer.addTransceiver("video", direction="recvonly")
        peer.addTransceiver("audio", direction="recvonly")
        await peer.setLocalDescription(await peer.createOffer())
        deadline = time.monotonic() + 15.0
        while peer.iceGatheringState != "complete" and time.monotonic() < deadline:
            await asyncio.sleep(0.2)
        offer = {"type": peer.localDescription.type, "sdp": peer.localDescription.sdp}
        started = gl.start_stream_session(
            Identifier=group_arn,
            ApplicationIdentifier=app_arn,
            Protocol="WebRTC",
            SignalRequest=json.dumps(offer),
            ConnectionTimeoutSeconds=600,
            Description="sim2real-gls-listed",
        )
        return started["Arn"]
    finally:
        await peer.close()


def _wait_session_settled(gl, group_arn, arn, budget_s=240.0):
    """Poll a session until it has left ACTIVATING; it must be ACTIVE."""
    status = _poll(
        lambda: gl.get_stream_session(Identifier=group_arn, StreamSessionIdentifier=arn)["Status"],
        lambda s: s != "ACTIVATING",
        budget_s,
        "stream session to leave ACTIVATING",
    )
    assert status == "ACTIVE", f"stream session settled in {status!r}, expected ACTIVE"


def _terminate(gl, group_arn, arn, budget_s=40.0):
    """Terminate a session and wait until it reads TERMINATED or is gone."""
    try:
        if gl.get_stream_session(Identifier=group_arn, StreamSessionIdentifier=arn)["Status"] != "TERMINATED":
            gl.terminate_stream_session(Identifier=group_arn, StreamSessionIdentifier=arn)
        _poll(
            lambda: gl.get_stream_session(Identifier=group_arn, StreamSessionIdentifier=arn)["Status"],
            lambda s: s == "TERMINATED",
            budget_s,
            "stream session to reach TERMINATED",
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _disassociate(gl, group_arn, app_arn):
    try:
        gl.disassociate_applications(Identifier=group_arn, ApplicationIdentifiers=[app_arn])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _ready_application(ctx, gl, s3):
    bucket = ctx.unique_name("sim2real-gls-listed-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_object(Bucket=bucket, Key="content/launch.sh", Body=b"#!/bin/sh\nsleep 3600\n")
    app = gl.create_application(
        Description=ctx.unique_name("sim2real-gls-listed-app-"),
        RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
        ExecutablePath="launch.sh",
        ApplicationSourceUri=f"s3://{bucket}/content/",
        Tags={"sim2real": CHECK},
    )
    arn = app["Arn"]
    ctx.on_cleanup(lambda: _delete_application(gl, arn))
    status = _poll(
        lambda: gl.get_application(Identifier=arn)["Status"],
        lambda s: s in ("READY", "ERROR"),
        600.0,
        "application to finish processing",
    )
    assert status == "READY", f"application settled in {status!r}, expected READY"
    return arn


def _active_stream_group(ctx, gl):
    # gen6n_small hosts up to 12 sessions per compute resource, so 12 is its smallest capacity.
    group = gl.create_stream_group(
        Description=ctx.unique_name("sim2real-gls-listed-sg-"),
        StreamClass="gen6n_small",
        LocationConfigurations=[{"LocationName": ctx.region, "AlwaysOnCapacity": 0, "MaximumCapacity": 12}],
        Tags={"sim2real": CHECK},
    )
    arn = group["Arn"]
    ctx.on_cleanup(lambda: _delete_stream_group(gl, arn))

    def location_status():
        current = gl.get_stream_group(Identifier=arn)
        local = [loc["Status"] for loc in current.get("LocationStates", []) if loc["LocationName"] == ctx.region]
        return current["Status"], local[0] if local else None

    final = _poll(
        location_status,
        lambda st: st[0] in ("ACTIVE", "ACTIVE_WITH_ERRORS", "ERROR") and st[1] in ("ACTIVE", "ERROR"),
        900.0,
        "stream group and its location to finish activating",
    )
    assert final == ("ACTIVE", "ACTIVE"), f"stream group settled in {final!r}, expected ('ACTIVE', 'ACTIVE')"
    return arn


def _delete_stream_group(gl, arn):
    try:
        gl.delete_stream_group(Identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_application(gl, arn, attempts=6):
    """DeleteApplication is refused while the stream group still holds the application; back off."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            gl.delete_application(Identifier=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code not in ("ConflictException", "ValidationException") or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _empty_and_delete_bucket(s3, bucket):
    try:
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _poll(read, done, budget_s, what):
    """Read until done(value); back off from 2 s to 15 s, and raise once the budget is spent."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out after {budget_s}s waiting for {what}; last value {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
