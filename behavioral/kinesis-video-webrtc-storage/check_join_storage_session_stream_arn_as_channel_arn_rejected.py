"""join-storage-session-stream-arn-as-channel-arn-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "join-storage-session-stream-arn-as-channel-arn-rejected"
GROUP = "not-found"
SERVICES = ["kinesis-video-webrtc-storage"]

_NOT_ACTIVE = "The requested channel is not found or not active."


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
    """(code, message) of the ClientError ``call`` raises; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"a refusal was expected, the call returned {answer!r}")


def _channel_state(kv, arn):
    try:
        return kv.describe_signaling_channel(ChannelARN=arn)["ChannelInfo"]["ChannelStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _wait_for(read, want, label, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} read {seen!r}, never {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """JoinStorageSession accepts a storage-linked channel's ARN but refuses the linked stream's ARN,
    which fits the channelArn pattern, as a channel not found; the stream stays mapped to its channel.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_webrtc_JoinStorageSession.html
    """
    kv = ctx.client("kinesisvideo")
    stream_arn = kv.create_stream(
        StreamName=ctx.unique_name("sim2real-kvsa-s-"), DataRetentionInHours=1, Tags={"sim2real": CHECK}
    )["StreamARN"]
    ctx.on_cleanup(_teardown(lambda: kv.delete_stream(StreamARN=stream_arn), "ResourceNotFoundException"))
    channel_arn = kv.create_signaling_channel(
        ChannelName=ctx.unique_name("sim2real-kvsa-c-"),
        ChannelType="SINGLE_MASTER",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelARN"]
    ctx.on_cleanup(
        _teardown(lambda: kv.delete_signaling_channel(ChannelARN=channel_arn), "ResourceNotFoundException")
    )
    _wait_for(lambda: kv.describe_stream(StreamARN=stream_arn)["StreamInfo"]["Status"], "ACTIVE", "stream")
    _wait_for(lambda: _channel_state(kv, channel_arn), "ACTIVE", "channel")
    kv.update_media_storage_configuration(
        ChannelARN=channel_arn, MediaStorageConfiguration={"StreamARN": stream_arn, "Status": "ENABLED"}
    )
    ctx.on_cleanup(
        _teardown(
            lambda: kv.update_media_storage_configuration(
                ChannelARN=channel_arn, MediaStorageConfiguration={"Status": "DISABLED"}
            ),
            "ResourceNotFoundException",
        )
    )

    endpoints = kv.get_signaling_channel_endpoint(
        ChannelARN=channel_arn,
        SingleMasterChannelEndpointConfiguration={"Protocols": ["WEBRTC"], "Role": "MASTER"},
    )["ResourceEndpointList"]
    hosts = [e["ResourceEndpoint"] for e in endpoints if e["Protocol"] == "WEBRTC"]
    assert len(hosts) == 1, f"expected exactly one WEBRTC endpoint, got {endpoints!r}"
    producer = ctx.client("kinesis-video-webrtc-storage", endpoint_url=ctx.endpoint_url(hosts[0]))

    producer.join_storage_session(channelArn=channel_arn)
    got = _rejection(lambda: producer.join_storage_session(channelArn=stream_arn))
    assert got == ("ResourceNotFoundException", _NOT_ACTIVE), (
        f"JoinStorageSession given the linked stream's ARN as channelArn: {got!r}"
    )
    mapped = kv.describe_mapped_resource_configuration(StreamARN=stream_arn)["MappedResourceConfigurationList"]
    assert [m.get("ARN") for m in mapped] == [channel_arn], (
        f"the stream's mapping after the refused join should name only its channel: {mapped!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
