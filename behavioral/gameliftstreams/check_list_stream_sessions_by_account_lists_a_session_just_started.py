"""list-stream-sessions-by-account-lists-a-session-just-started."""
from __future__ import annotations

import asyncio
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "list-stream-sessions-by-account-lists-a-session-just-started"
GROUP = "read-after-write"
SERVICES = ["gameliftstreams"]

_PROVISIONING = ("INITIALIZED", "PROCESSING", "ACTIVATING", "UPDATING_LOCATIONS")


def _require_arn(ctx, arn, resource, what):
    """Assert ``arn`` is this service's ARN for ``resource`` in this Region and account."""
    prefix = rf"arn:aws:gameliftstreams:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
    assert re.fullmatch(prefix + resource, arn), f"{what} returned an Arn not shaped {resource!r}"


def _ignore_missing(call):
    """Run a teardown call; only ResourceNotFoundException means it is already gone."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _wait(read, done, what, budget_s=900.0):
    """Poll ``read`` until ``done`` accepts its answer, raising with the last answer otherwise."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {got!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _account_sessions(gls, **filters):
    """Session summaries from every page of ListStreamSessionsByAccount, keyed by Arn."""
    found = {}
    for page in gls.get_paginator("list_stream_sessions_by_account").paginate(
        **filters, PaginationConfig={"PageSize": 25, "MaxItems": 1000}
    ):
        for item in page["Items"]:
            found[item["Arn"]] = item
    return found


async def _webrtc_offer() -> str:
    """A complete SDP offer, ICE gathered, receiving audio and video over a data channel peer."""
    from aiortc import RTCConfiguration, RTCPeerConnection

    peer = RTCPeerConnection(RTCConfiguration(iceServers=[]))
    try:
        peer.createDataChannel("probe")
        peer.addTransceiver("video", direction="recvonly")
        peer.addTransceiver("audio", direction="recvonly")
        await peer.setLocalDescription(await peer.createOffer())
        give_up = time.monotonic() + 20.0
        while peer.iceGatheringState != "complete" and time.monotonic() < give_up:
            await asyncio.sleep(0.25)
        return json.dumps({"type": peer.localDescription.type, "sdp": peer.localDescription.sdp})
    finally:
        await peer.close()


def _end_session(gls, group_arn, session_arn):
    """Terminate the session unless it already ended, then wait for TERMINATED."""
    current = gls.get_stream_session(Identifier=group_arn, StreamSessionIdentifier=session_arn)
    if current["Status"] not in ("TERMINATING", "TERMINATED"):
        gls.terminate_stream_session(Identifier=group_arn, StreamSessionIdentifier=session_arn)
    _wait(
        lambda: gls.get_stream_session(Identifier=group_arn, StreamSessionIdentifier=session_arn),
        lambda s: s["Status"] == "TERMINATED",
        "a TERMINATED session",
        budget_s=300.0,
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListStreamSessionsByAccount lists a session just started with its application and location;
    its Status=ACTIVE filter lists it while live; once terminated, only Status=TERMINATED does.
    """
    try:
        import aiortc  # noqa: F401
    except ImportError as exc:
        raise RequiredToolMissing(["aiortc"]) from exc

    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-sessacct-")
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: s3.delete_bucket(Bucket=bucket))
    s3.put_object(Bucket=bucket, Key="pkg/launch.sh", Body=b"#!/bin/sh\nexec sleep 1800\n")
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket, Key="pkg/launch.sh"))
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "gameliftstreams.amazonaws.com"},
            "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))

    app_arn = gls.create_application(
        Description=ctx.unique_name("sim2real-sessacct-app-"),
        RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
        ExecutablePath="launch.sh",
        ApplicationSourceUri=f"s3://{bucket}/pkg",
        Tags={"sim2real": CHECK},
    )["Arn"]
    ctx.on_cleanup(lambda: _ignore_missing(lambda: gls.delete_application(Identifier=app_arn)))
    _require_arn(ctx, app_arn, r"application/a-[A-Za-z0-9]+", "CreateApplication")
    app = _wait(
        lambda: gls.get_application(Identifier=app_arn),
        lambda a: a["Status"] not in _PROVISIONING,
        "a settled application",
    )
    assert app["Status"] == "READY", f"application settled at {app['Status']!r}"

    group_arn = gls.create_stream_group(
        Description=ctx.unique_name("sim2real-sessacct-sg-"),
        StreamClass="gen6n_small",
        LocationConfigurations=[
            {"LocationName": ctx.region, "AlwaysOnCapacity": 0, "MaximumCapacity": 12}
        ],
        Tags={"sim2real": CHECK},
    )["Arn"]
    ctx.on_cleanup(lambda: _ignore_missing(lambda: gls.delete_stream_group(Identifier=group_arn)))
    _require_arn(ctx, group_arn, r"streamgroup/sg-[A-Za-z0-9]+", "CreateStreamGroup")
    group_id = group_arn.rsplit("/", 1)[1]
    group = _wait(
        lambda: gls.get_stream_group(Identifier=group_arn),
        lambda g: g["Status"] not in _PROVISIONING
        and all(loc["Status"] != "ACTIVATING" for loc in g.get("LocationStates", [])),
        "a settled stream group",
    )
    assert group["Status"] == "ACTIVE", f"stream group settled at {group['Status']!r}"

    gls.associate_applications(Identifier=group_arn, ApplicationIdentifiers=[app_arn])
    ctx.on_cleanup(lambda: _ignore_missing(
        lambda: gls.disassociate_applications(
            Identifier=group_arn, ApplicationIdentifiers=[app_arn]
        )
    ))
    _wait(
        lambda: gls.get_application(Identifier=app_arn).get("ReplicationStatuses", []),
        lambda rs: any(r["Location"] == ctx.region and r["Status"] == "COMPLETED" for r in rs),
        "completed application replication",
        budget_s=600.0,
    )

    session_arn = gls.start_stream_session(
        Identifier=group_arn,
        ApplicationIdentifier=app_arn,
        Protocol="WebRTC",
        SignalRequest=asyncio.run(_webrtc_offer()),
        Locations=[ctx.region],
        SessionLengthSeconds=900,
        ConnectionTimeoutSeconds=600,
    )["Arn"]
    ctx.on_cleanup(lambda: _end_session(gls, group_arn, session_arn))
    _require_arn(
        ctx, session_arn, rf"streamsession/{re.escape(group_id)}/[A-Za-z0-9-]+",
        "StartStreamSession",
    )

    listed = _wait(
        lambda: _account_sessions(gls),
        lambda found: session_arn in found,
        "the started session in ListStreamSessionsByAccount",
        budget_s=300.0,
    )[session_arn]
    assert listed["ApplicationArn"] == app_arn, "the listed session names another application"
    assert listed["Location"] == ctx.region, (
        f"listed Location {listed['Location']!r}, expected {ctx.region!r}"
    )
    assert listed["Protocol"] == "WebRTC", f"listed Protocol {listed['Protocol']!r}"

    live = _wait(
        lambda: gls.get_stream_session(Identifier=group_arn, StreamSessionIdentifier=session_arn),
        lambda s: s["Status"] != "ACTIVATING",
        "a session past ACTIVATING",
        budget_s=900.0,
    )
    assert live["Status"] == "ACTIVE", f"the session settled at {live['Status']!r}, not ACTIVE"
    active = _wait(
        lambda: _account_sessions(gls, Status="ACTIVE"),
        lambda found: session_arn in found,
        "the live session under the ACTIVE filter",
        budget_s=300.0,
    )[session_arn]
    assert active["Status"] == "ACTIVE", f"ACTIVE filter returned {active['Status']!r}"
    _end_session(gls, group_arn, session_arn)

    ended = _wait(
        lambda: _account_sessions(gls, Status="TERMINATED"),
        lambda found: session_arn in found,
        "the session under the TERMINATED filter",
        budget_s=300.0,
    )[session_arn]
    assert ended["Status"] == "TERMINATED", f"TERMINATED filter returned {ended['Status']!r}"
    still_active = _account_sessions(gls, Status="ACTIVE")
    assert session_arn not in still_active, "a TERMINATED session is listed under Status=ACTIVE"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
