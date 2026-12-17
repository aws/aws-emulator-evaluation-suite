"""exported-session-files-land-in-own-bucket-as-zip."""
from __future__ import annotations

import asyncio
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "exported-session-files-land-in-own-bucket-as-zip"
GROUP = "data-plane"
SERVICES = ["gameliftstreams", "s3"]

_MARKER = "session-marker.txt"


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


def _launch_script(token: str) -> bytes:
    """A launcher that writes ``token`` beside itself, then keeps the session busy."""
    return (
        "#!/bin/sh\n"
        f'printf "%s" "{token}" > "$(dirname "$0")/{_MARKER}"\n'
        "sleep 1800\n"
    ).encode()


def _export_settled(gls, group_arn, session_arn, budget_s):
    """Wait until the session's export leaves PENDING; the bucket must outlive the upload."""
    return _wait_for(
        lambda: gls.get_stream_session(Identifier=group_arn, StreamSessionIdentifier=session_arn),
        lambda s: s.get("ExportFilesMetadata", {}).get("Status") in ("SUCCEEDED", "FAILED"),
        "session file export",
        budget_s=budget_s,
    )


def _end_session_and_export(gls, group_arn, session_arn, budget_s):
    _stop_session(gls, group_arn, session_arn, budget_s)
    _export_settled(gls, group_arn, session_arn, budget_s)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """Files an application writes during a stream session are exported, once the session ends,
    as a zip at the requested S3 key, and the export is reported SUCCEEDED with that URI.

    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/apireference/API_ExportStreamSessionFiles.html
    """
    try:
        import aiortc  # noqa: F401
    except ImportError as exc:
        raise RequiredToolMissing(["aiortc"]) from exc

    s3 = ctx.client("s3")
    gls = ctx.client("gameliftstreams")
    budget = ctx.time_left() or 900.0
    token = ctx.unique_name("marker-")

    bucket = ctx.unique_name("sim2real-behav-glsexport-")
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="build/launch.sh", Body=_launch_script(token))

    app = gls.create_application(
        Description=ctx.unique_name("sim2real-export-app-"),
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
        Description=ctx.unique_name("sim2real-export-sg-"),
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

    started = gls.start_stream_session(
        Identifier=group_arn,
        ApplicationIdentifier=app_id,
        Protocol="WebRTC",
        SignalRequest=asyncio.run(_webrtc_offer()),
        ConnectionTimeoutSeconds=900,
    )
    session_arn = started["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: _stop_session(gls, group_arn, session_arn, 120), "ResourceNotFoundException")
    )

    live = _wait_for(
        lambda: gls.get_stream_session(Identifier=group_arn, StreamSessionIdentifier=session_arn),
        lambda s: s["Status"] in ("ACTIVE", "CONNECTED", "TERMINATED", "ERROR"),
        "session placement",
        budget_s=240,
    )
    assert live["Status"] == "ACTIVE", f"session ended {live['Status']!r} ({live.get('StatusReason')!r})"

    export_key = f"exports/{token}.zip"
    export_uri = f"s3://{bucket}/{export_key}"
    gls.export_stream_session_files(
        Identifier=group_arn, StreamSessionIdentifier=session_arn, OutputUri=export_uri
    )
    ctx.on_cleanup(
        _teardown(
            lambda: _end_session_and_export(gls, group_arn, session_arn, 300),
            "ResourceNotFoundException",
        )
    )

    gls.terminate_stream_session(Identifier=group_arn, StreamSessionIdentifier=session_arn)
    left = ctx.time_left() or 900.0
    settled = _export_settled(gls, group_arn, session_arn, min(600, left * 0.5))
    metadata = settled["ExportFilesMetadata"]
    assert metadata["Status"] == "SUCCEEDED", f"export ended {metadata!r}"
    assert metadata["OutputUri"] == export_uri, f"export URI became {metadata.get('OutputUri')!r}"

    keys = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket, Prefix="exports/").get("Contents", [])]
    assert keys == [export_key], f"export prefix holds {keys!r}, expected only {export_key!r}"
    blob = s3.get_object(Bucket=bucket, Key=export_key)["Body"].read()
    archive = zipfile.ZipFile(io.BytesIO(blob))
    names = archive.namelist()
    markers = [n for n in names if n.startswith("application/") and n.endswith(_MARKER)]
    assert len(markers) == 1, f"no single application/ marker among {len(names)} entries: {names[:20]!r}"
    written = archive.read(markers[0]).decode()
    assert written == token, f"marker holds {written!r}, the application wrote {token!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
