"""start-stream-session-unassociated-application-rejected."""
from __future__ import annotations

import asyncio
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "start-stream-session-unassociated-application-rejected"
GROUP = "error-semantics"
SERVICES = ["gameliftstreams", "s3"]

_LAUNCH_SCRIPT = b"#!/bin/sh\nsleep 1800\n"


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


def _refusal(call):
    """The (code, message) a refused ``call()`` raises; a success raises naming what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected StartStreamSession to be refused, it returned {answer!r}")


def _sessions_for(gls, group_arn, app_arn):
    found = []
    for page in gls.get_paginator("list_stream_sessions").paginate(Identifier=group_arn):
        found.extend(i["Arn"] for i in page["Items"] if i.get("ApplicationArn") == app_arn)
    return found


def _ready_application(ctx, gls, bucket):
    app = gls.create_application(
        Description=ctx.unique_name("sim2real-unassoc-app-"),
        RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
        ExecutablePath="launch.sh",
        ApplicationSourceUri=f"s3://{bucket}/build/",
        Tags={"sim2real": CHECK},
    )
    app_id = app["Id"]
    ctx.on_cleanup(
        _teardown(lambda: _delete_application_and_wait(gls, app_id, 120), "ResourceNotFoundException")
    )
    return app_id


def _await_ready(gls, app_id, budget_s):
    final = _wait_for(
        lambda: gls.get_application(Identifier=app_id),
        lambda a: a["Status"] in ("READY", "ERROR"),
        "application processing",
        budget_s=budget_s,
    )
    assert final["Status"] == "READY", f"application ended {final['Status']!r}: {final!r}"
    return final


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartStreamSession refuses a READY application that is not associated with the stream
    group and starts no session for it; once associated, the identical request starts one.

    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/developerguide/stream-sessions.html
    """
    try:
        import aiortc  # noqa: F401
    except ImportError as exc:
        raise RequiredToolMissing(["aiortc"]) from exc

    s3 = ctx.client("s3")
    gls = ctx.client("gameliftstreams")
    budget = ctx.time_left() or 900.0

    bucket = ctx.unique_name("sim2real-behav-glsassoc-")
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="build/launch.sh", Body=_LAUNCH_SCRIPT)

    linked_id = _ready_application(ctx, gls, bucket)
    loose_id = _ready_application(ctx, gls, bucket)

    group = gls.create_stream_group(
        Description=ctx.unique_name("sim2real-unassoc-sg-"),
        StreamClass="gen6n_small",
        LocationConfigurations=[{"LocationName": ctx.region, "MaximumCapacity": 12}],
        Tags={"sim2real": CHECK},
    )
    group_arn = group["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: gls.delete_stream_group(Identifier=group_arn), "ResourceNotFoundException")
    )

    _await_ready(gls, linked_id, min(600, budget * 0.3))
    loose = _await_ready(gls, loose_id, min(600, budget * 0.3))

    def location_settled(g):
        states = {loc["LocationName"]: loc["Status"] for loc in g.get("LocationStates", [])}
        return g["Status"] == "ACTIVE" and states.get(ctx.region) == "ACTIVE"

    _wait_for(
        lambda: gls.get_stream_group(Identifier=group_arn),
        location_settled,
        "stream group and its home location becoming ACTIVE",
        budget_s=min(900, budget * 0.5),
    )

    gls.associate_applications(Identifier=group_arn, ApplicationIdentifiers=[linked_id])
    ctx.on_cleanup(
        _teardown(
            lambda: gls.disassociate_applications(
                Identifier=group_arn, ApplicationIdentifiers=[linked_id]
            ),
            "ResourceNotFoundException",
        )
    )
    linked = gls.get_application(Identifier=linked_id)
    assert group_arn in linked.get("AssociatedStreamGroups", []), (
        f"associated application lists {len(linked.get('AssociatedStreamGroups', []))} group(s)"
    )

    offer = asyncio.run(_webrtc_offer())

    def start(app_id):
        return gls.start_stream_session(
            Identifier=group_arn,
            ApplicationIdentifier=app_id,
            Protocol="WebRTC",
            SignalRequest=offer,
            ConnectionTimeoutSeconds=600,
        )

    code, message = _refusal(lambda: start(loose_id))
    # Every refusal ends with a per-request "(Internal ID: <uuid>)" suffix.
    stated, marker, request_ref = message.rpartition(" (Internal ID: ")
    assert marker and re.fullmatch(r"[0-9a-f-]{36}\)", request_ref), f"message tail {message!r}"
    expected = (
        "ValidationException",
        f"Application '{loose['Arn']}' is not associated with stream group '{group_arn}'",
    )
    assert (code, stated) == expected, f"unassociated application: got {code!r} {message!r}"
    assert _sessions_for(gls, group_arn, loose["Arn"]) == [], "a refused start left a session"

    gls.associate_applications(Identifier=group_arn, ApplicationIdentifiers=[loose_id])
    ctx.on_cleanup(
        _teardown(
            lambda: gls.disassociate_applications(
                Identifier=group_arn, ApplicationIdentifiers=[loose_id]
            ),
            "ResourceNotFoundException",
        )
    )
    started = start(loose_id)
    session_arn = started["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: _stop_session(gls, group_arn, session_arn, 120), "ResourceNotFoundException")
    )
    placed = _wait_for(
        lambda: gls.get_stream_session(Identifier=group_arn, StreamSessionIdentifier=session_arn),
        lambda s: s["Status"] in ("ACTIVE", "CONNECTED", "TERMINATED", "ERROR"),
        "session placement",
        budget_s=240,
    )
    assert placed["Status"] == "ACTIVE", (
        f"start after association ended {placed['Status']!r} ({placed.get('StatusReason')!r})"
    )
    assert _sessions_for(gls, group_arn, loose["Arn"]) == [session_arn], (
        "the session started after association is not listed for its application"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
