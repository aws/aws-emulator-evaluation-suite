"""viewer-join-on-deleted-channel-not-found."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "viewer-join-on-deleted-channel-not-found"
GROUP = "not-found"
SERVICES = ["kinesis-video-webrtc-storage"]

_ABSENT = "ResourceNotFoundException"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _code_and_message(call) -> tuple:
    """Error code and message of the refused ``call``; an accepted call raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the viewer join was accepted: {answer!r}")


def _wait_for(read, wanted, label, budget_s=120.0):
    stop = time.monotonic() + budget_s
    while True:
        state = read()
        if state == wanted:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"{label} reads {state!r}, never {wanted!r}")
        time.sleep(2)


def _channel_state(kv, arn):
    try:
        return kv.describe_signaling_channel(ChannelARN=arn)["ChannelInfo"]["ChannelStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _ABSENT:
            return "GONE"
        raise


def _storage_off(kv, arn):
    conf = kv.describe_media_storage_configuration(ChannelARN=arn)["MediaStorageConfiguration"]
    if conf.get("Status") == "ENABLED":
        kv.update_media_storage_configuration(ChannelARN=arn, MediaStorageConfiguration={"Status": "DISABLED"})


def _viewer_client(ctx, kv, channel):
    found = kv.get_signaling_channel_endpoint(
        ChannelARN=channel,
        SingleMasterChannelEndpointConfiguration={"Protocols": ["WEBRTC"], "Role": "VIEWER"},
    )["ResourceEndpointList"]
    hosts = [e["ResourceEndpoint"] for e in found if e["Protocol"] == "WEBRTC"]
    assert len(hosts) == 1, f"viewer endpoint lookup gave {found!r}, wanted one WEBRTC entry"
    return ctx.client("kinesis-video-webrtc-storage", endpoint_url=ctx.endpoint_url(hosts[0]))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A viewer admitted to a storage-linked channel is refused ResourceNotFoundException on that
    same channel ARN once the channel is unlinked and deleted; a channel still linked admits it.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_webrtc_JoinStorageSessionAsViewer.html
    """
    kv = ctx.client("kinesisvideo")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    kept_stream = kv.create_stream(
        StreamName=ctx.unique_name("sim2real-kvdv-ks-"), DataRetentionInHours=1, Tags={"sim2real": CHECK}
    )["StreamARN"]
    ctx.on_cleanup(_teardown(lambda: kv.delete_stream(StreamARN=kept_stream), _ABSENT))
    dropped_stream = kv.create_stream(
        StreamName=ctx.unique_name("sim2real-kvdv-ds-"), DataRetentionInHours=1, Tags={"sim2real": CHECK}
    )["StreamARN"]
    ctx.on_cleanup(_teardown(lambda: kv.delete_stream(StreamARN=dropped_stream), _ABSENT))

    kept = kv.create_signaling_channel(
        ChannelName=ctx.unique_name("sim2real-kvdv-kc-"), ChannelType="SINGLE_MASTER", Tags=marker
    )["ChannelARN"]
    ctx.on_cleanup(_teardown(lambda: kv.delete_signaling_channel(ChannelARN=kept), _ABSENT))
    dropped = kv.create_signaling_channel(
        ChannelName=ctx.unique_name("sim2real-kvdv-dc-"), ChannelType="SINGLE_MASTER", Tags=marker
    )["ChannelARN"]
    ctx.on_cleanup(_teardown(lambda: kv.delete_signaling_channel(ChannelARN=dropped), _ABSENT))

    for s in (kept_stream, dropped_stream):
        _wait_for(lambda s=s: kv.describe_stream(StreamARN=s)["StreamInfo"]["Status"], "ACTIVE", "stream")
    for c in (kept, dropped):
        _wait_for(lambda c=c: _channel_state(kv, c), "ACTIVE", "channel")

    kv.update_media_storage_configuration(
        ChannelARN=kept, MediaStorageConfiguration={"StreamARN": kept_stream, "Status": "ENABLED"}
    )
    ctx.on_cleanup(_teardown(lambda: _storage_off(kv, kept), _ABSENT))
    kv.update_media_storage_configuration(
        ChannelARN=dropped, MediaStorageConfiguration={"StreamARN": dropped_stream, "Status": "ENABLED"}
    )
    ctx.on_cleanup(_teardown(lambda: _storage_off(kv, dropped), _ABSENT))

    viewer = _viewer_client(ctx, kv, dropped)
    client_id = ctx.unique_name("kvdv-viewer-")

    # positive control: the linked channel admits the viewer before it is removed
    viewer.join_storage_session_as_viewer(channelArn=dropped, clientId=client_id)

    _storage_off(kv, dropped)
    kv.delete_signaling_channel(ChannelARN=dropped)
    _wait_for(lambda: _channel_state(kv, dropped), "GONE", "deleted channel")

    got = _code_and_message(lambda: viewer.join_storage_session_as_viewer(channelArn=dropped, clientId=client_id))
    assert got == (_ABSENT, "The requested channel is not found or not active."), (
        f"viewer join on the deleted channel: {got!r}"
    )

    # the channel that stays linked still admits the same viewer id
    _viewer_client(ctx, kv, kept).join_storage_session_as_viewer(channelArn=kept, clientId=client_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
