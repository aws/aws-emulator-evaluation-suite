"""join-storage-session-unlinked-channel-reports-no-mapping."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "join-storage-session-unlinked-channel-reports-no-mapping"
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


def _refused(fn) -> tuple:
    """The (code, message) pair ``fn`` is refused with; acceptance is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _wait_active(read, what):
    deadline = time.monotonic() + 90
    status = None
    while True:
        status = read()
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} stayed {status!r} instead of reaching ACTIVE")
        time.sleep(2)


def _storage_conf(kv, arn):
    return kv.describe_media_storage_configuration(ChannelARN=arn)["MediaStorageConfiguration"]


def _disable_when_enabled(kv, arn):
    if _storage_conf(kv, arn).get("Status") == "ENABLED":
        kv.update_media_storage_configuration(ChannelARN=arn, MediaStorageConfiguration={"Status": "DISABLED"})


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once a channel's media storage is set DISABLED, JoinStorageSession on it is refused
    InvalidArgumentException naming the channel; linking the stream again makes the join succeed.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_webrtc_JoinStorageSession.html
    """
    kv = ctx.client("kinesisvideo")
    stream_arn = kv.create_stream(
        StreamName=ctx.unique_name("sim2real-kvum-st-"), DataRetentionInHours=1, Tags={"sim2real": CHECK}
    )["StreamARN"]
    ctx.on_cleanup(_teardown(lambda: kv.delete_stream(StreamARN=stream_arn), "ResourceNotFoundException"))
    channel = kv.create_signaling_channel(
        ChannelName=ctx.unique_name("sim2real-kvum-ch-"),
        ChannelType="SINGLE_MASTER",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelARN"]
    ctx.on_cleanup(_teardown(lambda: kv.delete_signaling_channel(ChannelARN=channel), "ResourceNotFoundException"))
    _wait_active(lambda: kv.describe_stream(StreamARN=stream_arn)["StreamInfo"]["Status"], "stream")
    _wait_active(lambda: kv.describe_signaling_channel(ChannelARN=channel)["ChannelInfo"]["ChannelStatus"], "channel")

    link = {"StreamARN": stream_arn, "Status": "ENABLED"}
    kv.update_media_storage_configuration(ChannelARN=channel, MediaStorageConfiguration=link)
    ctx.on_cleanup(_teardown(lambda: _disable_when_enabled(kv, channel), "ResourceNotFoundException"))

    endpoints = kv.get_signaling_channel_endpoint(
        ChannelARN=channel,
        SingleMasterChannelEndpointConfiguration={"Protocols": ["WEBRTC"], "Role": "MASTER"},
    )["ResourceEndpointList"]
    hosts = [e["ResourceEndpoint"] for e in endpoints if e["Protocol"] == "WEBRTC"]
    assert len(hosts) == 1, f"expected exactly one WEBRTC endpoint, got {endpoints!r}"
    storage = ctx.client("kinesis-video-webrtc-storage", endpoint_url=ctx.endpoint_url(hosts[0]))

    storage.join_storage_session(channelArn=channel)

    kv.update_media_storage_configuration(ChannelARN=channel, MediaStorageConfiguration={"Status": "DISABLED"})
    conf = _storage_conf(kv, channel)
    assert conf.get("Status") == "DISABLED", f"storage configuration after unlinking: {conf!r}"

    got = _refused(lambda: storage.join_storage_session(channelArn=channel))
    expected = ("InvalidArgumentException", f"No mapping found for the ChannelARN: {channel}")
    assert got == expected, f"join on the unlinked channel: {got!r}"

    kv.update_media_storage_configuration(ChannelARN=channel, MediaStorageConfiguration=link)
    conf = _storage_conf(kv, channel)
    assert (conf.get("Status"), conf.get("StreamARN")) == ("ENABLED", stream_arn), (
        f"storage configuration after linking again: {conf!r}"
    )
    storage.join_storage_session(channelArn=channel)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
