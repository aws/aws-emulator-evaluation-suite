"""join-storage-session-as-viewer-off-pattern-client-id-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "join-storage-session-as-viewer-off-pattern-client-id-rejected"
GROUP = "validation"
SERVICES = ["kinesis-video-webrtc-storage"]


def _refusal(fn) -> dict:
    """The Error of the ClientError ``fn`` raises, plus its HTTP status; a success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return {**exc.response["Error"], "status": exc.response["ResponseMetadata"]["HTTPStatusCode"]}
    raise AssertionError(f"the call was accepted instead of refused: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """JoinStorageSessionAsViewer refuses a clientId holding one space, '!' or '/' with BadRequestException
    "Invalid request body" and holds no viewer slot: three legal ids using '_', '.', '-' and digits fill all three.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_webrtc_JoinStorageSessionAsViewer.html
    """
    kv = ctx.client("kinesisvideo")
    channel_arn = _linked_channel(ctx, kv)
    storage = ctx.client(
        "kinesis-video-webrtc-storage",
        endpoint_url=ctx.endpoint_url(_published(kv, channel_arn, "WEBRTC", "VIEWER")),
    )
    stem = ctx.unique_name("guest")
    expected = {"Code": "BadRequestException", "Message": "Invalid request body", "status": 400}
    # Each refused id differs from a legal one by a single character outside the pattern.
    for bad in (" ", "!", "/"):
        off_pattern = f"{stem}{bad}seat"
        got = _refusal(
            lambda cid=off_pattern: storage.join_storage_session_as_viewer(channelArn=channel_arn, clientId=cid)
        )
        assert {k: got.get(k) for k in expected} == expected, f"clientId with {bad!r} answered {got!r}"

    # Each legal join consumes one of the channel's three viewer slots; a refused id must hold none.
    for client_id in (f"{stem}_seat", f"{stem}.seat", f"{stem}-seat7"):
        storage.join_storage_session_as_viewer(channelArn=channel_arn, clientId=client_id)

    full = _refusal(lambda: storage.join_storage_session_as_viewer(channelArn=channel_arn, clientId=f"{stem}-4"))
    assert (full.get("Code"), full.get("Message")) == (
        "ClientLimitExceededException",
        "Maximum number of viewers connected to the session!",
    ), f"a fourth distinct viewer answered {full!r}"


def _published(kv, channel_arn: str, protocol: str, role: str) -> str:
    listing = kv.get_signaling_channel_endpoint(
        ChannelARN=channel_arn,
        SingleMasterChannelEndpointConfiguration={"Protocols": [protocol], "Role": role},
    )["ResourceEndpointList"]
    found = [e["ResourceEndpoint"] for e in listing if e["Protocol"] == protocol]
    assert found, f"no {protocol} endpoint was returned: {listing!r}"
    return found[0]


def _gone_ok(undo, code: str):
    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return runner


def _poll_active(read, what: str, budget_s: float = 90.0) -> None:
    deadline = time.monotonic() + budget_s
    state = None
    while time.monotonic() < deadline:
        state = read()
        if state == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"{what} stayed {state!r} instead of reaching ACTIVE")


def _linked_channel(ctx, kv) -> str:
    """A new single-producer channel whose media storage is enabled to a new 1-hour stream."""
    label = [{"Key": "sim2real", "Value": CHECK}]
    channel_arn = kv.create_signaling_channel(
        ChannelName=ctx.unique_name("sim2real-rtcpat-"), ChannelType="SINGLE_MASTER", Tags=label
    )["ChannelARN"]
    ctx.on_cleanup(_gone_ok(lambda: kv.delete_signaling_channel(ChannelARN=channel_arn), "ResourceNotFoundException"))
    stream_arn = kv.create_stream(
        StreamName=ctx.unique_name("sim2real-rtcpat-"), DataRetentionInHours=1, Tags={"sim2real": CHECK}
    )["StreamARN"]
    ctx.on_cleanup(_gone_ok(lambda: kv.delete_stream(StreamARN=stream_arn), "ResourceNotFoundException"))
    _poll_active(
        lambda: kv.describe_signaling_channel(ChannelARN=channel_arn)["ChannelInfo"]["ChannelStatus"], "channel"
    )
    _poll_active(lambda: kv.describe_stream(StreamARN=stream_arn)["StreamInfo"]["Status"], "stream")
    kv.update_media_storage_configuration(
        ChannelARN=channel_arn, MediaStorageConfiguration={"StreamARN": stream_arn, "Status": "ENABLED"}
    )
    ctx.on_cleanup(
        _gone_ok(
            lambda: kv.update_media_storage_configuration(
                ChannelARN=channel_arn, MediaStorageConfiguration={"Status": "DISABLED"}
            ),
            "ResourceNotFoundException",
        )
    )
    return channel_arn


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
