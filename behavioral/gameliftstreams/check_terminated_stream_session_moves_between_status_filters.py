"""terminated-stream-session-moves-between-status-filters."""
from __future__ import annotations

import asyncio
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "terminated-stream-session-moves-between-status-filters"
GROUP = "lifecycle"
SERVICES = ["gameliftstreams", "s3"]

_LAUNCH_SCRIPT = b"#!/bin/sh\nsleep 1800\n"
_LIVE = ("ACTIVE", "CONNECTED", "PENDING_CLIENT_RECONNECTION", "RECONNECTING")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what, *, budget_s, pause_s=2.0):
    """Re-read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _empty_bucket_then_delete(s3, bucket):
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    if listed:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]})
    s3.delete_bucket(Bucket=bucket)


def _delete_application_and_wait(gls, app_id, budget_s):
    # DeleteApplication is refused while the application is still processing its content.
    _wait_for(
        lambda: gls.get_application(Identifier=app_id),
        lambda a: a["Status"] in ("READY", "ERROR"),
        "application settling before deletion",
        budget_s=budget_s,
    )
    gls.delete_application(Identifier=app_id)

    def gone():
        try:
            gls.get_application(Identifier=app_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait_for(gone, bool, "application deletion", budget_s=budget_s)


def _stop_session(gls, group_arn, session_arn, budget_s):
    """Terminate a session unless it already ended, then wait until it is TERMINATED."""
    current = gls.get_stream_session(Identifier=group_arn, StreamSessionIdentifier=session_arn)
    if current["Status"] != "TERMINATED":
        gls.terminate_stream_session(Identifier=group_arn, StreamSessionIdentifier=session_arn)
    _wait_for(
        lambda: gls.get_stream_session(Identifier=group_arn, StreamSessionIdentifier=session_arn),
        lambda s: s["Status"] == "TERMINATED",
        "session termination",
        budget_s=budget_s,
    )


async def _webrtc_offer() -> str:
    """A receive-only audio/video WebRTC offer whose ICE candidates are fully gathered."""
    from aiortc import RTCConfiguration, RTCPeerConnection

    peer = RTCPeerConnection(RTCConfiguration(iceServers=[]))
    try:
        peer.createDataChannel("input")
        peer.addTransceiver("video", direction="recvonly")
        peer.addTransceiver("audio", direction="recvonly")
        await peer.setLocalDescription(await peer.createOffer())
        give_up = time.monotonic() + 15.0
        while peer.iceGatheringState != "complete" and time.monotonic() < give_up:
            await asyncio.sleep(0.25)
        return json.dumps({"type": peer.localDescription.type, "sdp": peer.localDescription.sdp})
    finally:
        await peer.close()


def _session_arns(gls, group_arn, status):
    arns = []
    for page in gls.get_paginator("list_stream_sessions").paginate(
        Identifier=group_arn, Status=status
    ):
        arns.extend(item["Arn"] for item in page["Items"])
    return arns


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """A stream session started on a stream group reports its start settings, appears under the
    ACTIVE status filter, and once terminated ends TERMINATED and moves to the TERMINATED filter.

    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/developerguide/stream-sessions.html
    """
    try:
        import aiortc  # noqa: F401
    except ImportError as exc:
        raise RequiredToolMissing(["aiortc"]) from exc

    s3 = ctx.client("s3")
    gls = ctx.client("gameliftstreams")
    budget = ctx.time_left() or 900.0

    bucket = ctx.unique_name("sim2real-behav-glsterm-")
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="build/launch.sh", Body=_LAUNCH_SCRIPT)

    app = gls.create_application(
        Description=ctx.unique_name("sim2real-term-app-"),
        RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
        ExecutablePath="launch.sh",
        ApplicationSourceUri=f"s3://{bucket}/build/",
        Tags={"sim2real": CHECK},
    )
    app_id = app["Id"]
    ctx.on_cleanup(
        _teardown(lambda: _delete_application_and_wait(gls, app_id, 120), "ResourceNotFoundException")
    )

    group = gls.create_stream_group(
        Description=ctx.unique_name("sim2real-term-sg-"),
        StreamClass="gen6n_small",
        LocationConfigurations=[{"LocationName": ctx.region, "MaximumCapacity": 12}],
        Tags={"sim2real": CHECK},
    )
    group_arn = group["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: gls.delete_stream_group(Identifier=group_arn), "ResourceNotFoundException")
    )

    ready = _wait_for(
        lambda: gls.get_application(Identifier=app_id),
        lambda a: a["Status"] in ("READY", "ERROR"),
        "application processing",
        budget_s=min(600, budget * 0.3),
        pause_s=2.0,
    )
    assert ready["Status"] == "READY", f"application ended {ready['Status']!r}: {ready!r}"

    def location_settled(g):
        states = {loc["LocationName"]: loc["Status"] for loc in g.get("LocationStates", [])}
        return g["Status"] == "ACTIVE" and states.get(ctx.region) == "ACTIVE"

    _wait_for(
        lambda: gls.get_stream_group(Identifier=group_arn),
        location_settled,
        "stream group and its home location becoming ACTIVE",
        budget_s=min(900, budget * 0.5),
    )

    gls.associate_applications(Identifier=group_arn, ApplicationIdentifiers=[app_id])
    ctx.on_cleanup(
        _teardown(
            lambda: gls.disassociate_applications(
                Identifier=group_arn, ApplicationIdentifiers=[app_id]
            ),
            "ResourceNotFoundException",
        )
    )

    label = ctx.unique_name("sim2real-term-ss-")
    started = gls.start_stream_session(
        Identifier=group_arn,
        ApplicationIdentifier=app_id,
        Protocol="WebRTC",
        SignalRequest=asyncio.run(_webrtc_offer()),
        Description=label,
        ConnectionTimeoutSeconds=900,
        SessionLengthSeconds=1200,
        AdditionalEnvironmentVariables={"STREAM_MODE": "probe"},
    )
    session_arn = started["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: _stop_session(gls, group_arn, session_arn, 120), "ResourceNotFoundException")
    )

    live = _wait_for(
        lambda: gls.get_stream_session(Identifier=group_arn, StreamSessionIdentifier=session_arn),
        lambda s: s["Status"] in _LIVE + ("TERMINATED", "ERROR"),
        "session placement",
        budget_s=240,
    )
    assert live["Status"] == "ACTIVE", (
        f"with no client connected the session should be ACTIVE, got {live['Status']!r} "
        f"({live.get('StatusReason')!r})"
    )
    assert live["Description"] == label, f"Description {live.get('Description')!r}, sent {label!r}"
    assert live["ConnectionTimeoutSeconds"] == 900, f"timeout {live.get('ConnectionTimeoutSeconds')!r}"
    assert live["SessionLengthSeconds"] == 1200, f"length {live.get('SessionLengthSeconds')!r}"
    assert live["AdditionalEnvironmentVariables"] == {"STREAM_MODE": "probe"}, (
        f"environment {live.get('AdditionalEnvironmentVariables')!r}"
    )
    assert live["ApplicationArn"] == ready["Arn"], "session names a different application"
    assert live["Location"] == ctx.region, f"session placed in {live.get('Location')!r}"

    active_now = _session_arns(gls, group_arn, "ACTIVE")
    assert active_now == [session_arn], f"ACTIVE filter listed {len(active_now)} session(s)"
    assert _session_arns(gls, group_arn, "TERMINATED") == [], "TERMINATED filter listed a live session"

    gls.terminate_stream_session(Identifier=group_arn, StreamSessionIdentifier=session_arn)
    ended = _wait_for(
        lambda: gls.get_stream_session(Identifier=group_arn, StreamSessionIdentifier=session_arn),
        lambda s: s["Status"] in ("TERMINATED", "ERROR"),
        "session termination",
        budget_s=180,
    )
    assert ended["Status"] == "TERMINATED", f"terminated session ended {ended['Status']!r}"

    # A terminated session is still terminable per the documented status rule, and stays TERMINATED.
    gls.terminate_stream_session(Identifier=group_arn, StreamSessionIdentifier=session_arn)
    again = gls.get_stream_session(Identifier=group_arn, StreamSessionIdentifier=session_arn)
    assert again["Status"] == "TERMINATED", f"second terminate moved it to {again['Status']!r}"

    assert _session_arns(gls, group_arn, "ACTIVE") == [], "ACTIVE filter still lists the session"
    finished = _session_arns(gls, group_arn, "TERMINATED")
    assert finished == [session_arn], f"TERMINATED filter listed {len(finished)} session(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
