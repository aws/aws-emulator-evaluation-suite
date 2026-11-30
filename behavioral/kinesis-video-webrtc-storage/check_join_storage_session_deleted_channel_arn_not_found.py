"""join-storage-session-deleted-channel-arn-not-found."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "join-storage-session-deleted-channel-arn-not-found"
GROUP = "not-found"
SERVICES = ["kinesis-video-webrtc-storage"]

_GONE = "The requested channel is not found or not active."


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(read, want, what, budget_s=90.0):
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read()
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never reached {want!r}; last read {seen!r}")
        time.sleep(2)


def _channel_status_or_missing(kv, arn):
    try:
        return kv.describe_signaling_channel(ChannelARN=arn)["ChannelInfo"]["ChannelStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "MISSING"
        raise


def _unlink_if_enabled(kv, arn):
    conf = kv.describe_media_storage_configuration(ChannelARN=arn)["MediaStorageConfiguration"]
    if conf.get("Status") == "ENABLED":
        kv.update_media_storage_configuration(
            ChannelARN=arn, MediaStorageConfiguration={"Status": "DISABLED"}
        )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """JoinStorageSession for a deleted channel's ARN, or a live channel's name with another
    creation suffix, is refused ResourceNotFoundException, while the live channel still joins.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_webrtc_JoinStorageSession.html
    """
    kv = ctx.client("kinesisvideo")
    label = [{"Key": "sim2real", "Value": CHECK}]

    stream_arn = kv.create_stream(
        StreamName=ctx.unique_name("sim2real-kvnf-st-"), DataRetentionInHours=1, Tags={"sim2real": CHECK}
    )["StreamARN"]
    ctx.on_cleanup(_teardown(lambda: kv.delete_stream(StreamARN=stream_arn), "ResourceNotFoundException"))
    live = kv.create_signaling_channel(
        ChannelName=ctx.unique_name("sim2real-kvnf-live-"), ChannelType="SINGLE_MASTER", Tags=label
    )["ChannelARN"]
    ctx.on_cleanup(_teardown(lambda: kv.delete_signaling_channel(ChannelARN=live), "ResourceNotFoundException"))
    doomed = kv.create_signaling_channel(
        ChannelName=ctx.unique_name("sim2real-kvnf-dead-"), ChannelType="SINGLE_MASTER", Tags=label
    )["ChannelARN"]
    ctx.on_cleanup(_teardown(lambda: kv.delete_signaling_channel(ChannelARN=doomed), "ResourceNotFoundException"))

    _until(lambda: kv.describe_stream(StreamARN=stream_arn)["StreamInfo"]["Status"], "ACTIVE", "stream")
    _until(lambda: _channel_status_or_missing(kv, live), "ACTIVE", "live channel")
    _until(lambda: _channel_status_or_missing(kv, doomed), "ACTIVE", "second channel")

    kv.update_media_storage_configuration(
        ChannelARN=live, MediaStorageConfiguration={"StreamARN": stream_arn, "Status": "ENABLED"}
    )
    ctx.on_cleanup(_teardown(lambda: _unlink_if_enabled(kv, live), "ResourceNotFoundException"))

    published = kv.get_signaling_channel_endpoint(
        ChannelARN=live,
        SingleMasterChannelEndpointConfiguration={"Protocols": ["WEBRTC"], "Role": "MASTER"},
    )["ResourceEndpointList"]
    webrtc_hosts = [e["ResourceEndpoint"] for e in published if e["Protocol"] == "WEBRTC"]
    assert len(webrtc_hosts) == 1, f"expected one WEBRTC endpoint, got {published!r}"
    storage = ctx.client("kinesis-video-webrtc-storage", endpoint_url=ctx.endpoint_url(webrtc_hosts[0]))

    # positive control: the storage-enabled channel joins as the producing peer
    storage.join_storage_session(channelArn=live)

    kv.delete_signaling_channel(ChannelARN=doomed)
    _until(lambda: _channel_status_or_missing(kv, doomed), "MISSING", "deleted channel")

    got = _refusal(lambda: storage.join_storage_session(channelArn=doomed))
    assert got == ("ResourceNotFoundException", _GONE), f"join on the deleted channel: {got!r}"

    # same account, region and name as the live channel, but a creation suffix it never had
    prefix, suffix = live.rsplit("/", 1)
    forged = f"{prefix}/{int(suffix) + 1}"
    got = _refusal(lambda: storage.join_storage_session(channelArn=forged))
    assert got == ("ResourceNotFoundException", _GONE), f"join on the re-suffixed ARN: {got!r}"

    # the refusals left the live channel joinable
    storage.join_storage_session(channelArn=live)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
