"""join-storage-session-as-viewer-never-linked-channel-no-mapping."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "join-storage-session-as-viewer-never-linked-channel-no-mapping"
GROUP = "state-gated"
SERVICES = ["kinesis-video-webrtc-storage"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(call) -> tuple:
    """Code and message ``call`` fails with; raises when the call is accepted."""
    try:
        reply = call()
    except ClientError as exc:
        error = exc.response["Error"]
        return error.get("Code"), error.get("Message")
    raise AssertionError(f"expected the call to be rejected, it returned {reply!r}")


def _ready(read, label):
    limit = time.monotonic() + 90
    state = None
    while True:
        state = read()
        if state == "ACTIVE":
            return
        if time.monotonic() > limit:
            raise AssertionError(f"{label} is {state!r}, never ACTIVE")
        time.sleep(2)


def _make_stream(ctx, kv, prefix):
    arn = kv.create_stream(
        StreamName=ctx.unique_name(prefix), DataRetentionInHours=1, Tags={"sim2real": CHECK}
    )["StreamARN"]
    ctx.on_cleanup(_teardown(lambda: kv.delete_stream(StreamARN=arn), "ResourceNotFoundException"))
    return arn


def _make_channel(ctx, kv, prefix):
    arn = kv.create_signaling_channel(
        ChannelName=ctx.unique_name(prefix), ChannelType="SINGLE_MASTER", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["ChannelARN"]
    ctx.on_cleanup(_teardown(lambda: kv.delete_signaling_channel(ChannelARN=arn), "ResourceNotFoundException"))
    return arn


def _link(ctx, kv, channel, stream):
    kv.update_media_storage_configuration(
        ChannelARN=channel, MediaStorageConfiguration={"StreamARN": stream, "Status": "ENABLED"}
    )

    def unlink():
        conf = kv.describe_media_storage_configuration(ChannelARN=channel)["MediaStorageConfiguration"]
        if conf.get("Status") == "ENABLED":
            kv.update_media_storage_configuration(ChannelARN=channel, MediaStorageConfiguration={"Status": "DISABLED"})

    ctx.on_cleanup(_teardown(unlink, "ResourceNotFoundException"))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """JoinStorageSessionAsViewer on a channel never given media storage is refused
    InvalidArgumentException naming it; after the channel is linked, the same viewer joins.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_webrtc_JoinStorageSessionAsViewer.html
    """
    kv = ctx.client("kinesisvideo")
    first_stream = _make_stream(ctx, kv, "sim2real-kvvn-s1-")
    second_stream = _make_stream(ctx, kv, "sim2real-kvvn-s2-")
    linked = _make_channel(ctx, kv, "sim2real-kvvn-on-")
    bare = _make_channel(ctx, kv, "sim2real-kvvn-off-")
    for stream in (first_stream, second_stream):
        _ready(lambda s=stream: kv.describe_stream(StreamARN=s)["StreamInfo"]["Status"], "stream")
    for channel in (linked, bare):
        _ready(lambda c=channel: kv.describe_signaling_channel(ChannelARN=c)["ChannelInfo"]["ChannelStatus"], "channel")
    _link(ctx, kv, linked, first_stream)

    listed = kv.get_signaling_channel_endpoint(
        ChannelARN=linked,
        SingleMasterChannelEndpointConfiguration={"Protocols": ["WEBRTC"], "Role": "VIEWER"},
    )["ResourceEndpointList"]
    webrtc = [e["ResourceEndpoint"] for e in listed if e["Protocol"] == "WEBRTC"]
    assert len(webrtc) == 1, f"expected one WEBRTC endpoint for the viewer role, got {listed!r}"
    viewer = ctx.client("kinesis-video-webrtc-storage", endpoint_url=ctx.endpoint_url(webrtc[0]))
    client_id = ctx.unique_name("viewer-")

    # positive control: the linked channel admits this viewer
    viewer.join_storage_session_as_viewer(channelArn=linked, clientId=client_id)

    got = _rejection(lambda: viewer.join_storage_session_as_viewer(channelArn=bare, clientId=client_id))
    expected = ("InvalidArgumentException", f"No mapping found for the ChannelARN: {bare}")
    assert got == expected, f"viewer join on the channel without storage: {got!r}"

    conf = kv.describe_media_storage_configuration(ChannelARN=bare)["MediaStorageConfiguration"]
    assert conf.get("Status") == "DISABLED", f"storage configuration of the channel never linked: {conf!r}"

    _link(ctx, kv, bare, second_stream)
    viewer.join_storage_session_as_viewer(channelArn=bare, clientId=client_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
