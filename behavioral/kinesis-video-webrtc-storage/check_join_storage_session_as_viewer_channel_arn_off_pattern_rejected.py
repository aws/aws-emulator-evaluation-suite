"""join-storage-session-as-viewer-channel-arn-off-pattern-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "join-storage-session-as-viewer-channel-arn-off-pattern-rejected"
GROUP = "validation"
SERVICES = ["kinesis-video-webrtc-storage"]

_VIEWER_CAP = 3
_BAD_BODY = ("BadRequestException", "Invalid request body")
_CAP_MESSAGE = "Maximum number of viewers connected to the session!"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {result!r}")


def _await_active(read_status, what: str, budget_s: float = 90.0) -> None:
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read_status()
        if seen == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} stayed {seen!r} instead of reaching ACTIVE")
        time.sleep(2)


def _storage_backed_channel(ctx, kv) -> str:
    """A signaling channel linked to its own stream with media storage ENABLED; returns its ARN."""
    label = {"Key": "sim2real", "Value": CHECK}
    chan = kv.create_signaling_channel(
        ChannelName=ctx.unique_name("sim2real-kvwsc-"), ChannelType="SINGLE_MASTER", Tags=[label]
    )["ChannelARN"]
    ctx.on_cleanup(
        _teardown(lambda a=chan: kv.delete_signaling_channel(ChannelARN=a), "ResourceNotFoundException")
    )
    strm = kv.create_stream(
        StreamName=ctx.unique_name("sim2real-kvwss-"), DataRetentionInHours=1,
        Tags={label["Key"]: label["Value"]},
    )["StreamARN"]
    ctx.on_cleanup(_teardown(lambda a=strm: kv.delete_stream(StreamARN=a), "ResourceNotFoundException"))
    _await_active(
        lambda: kv.describe_signaling_channel(ChannelARN=chan)["ChannelInfo"]["ChannelStatus"], "channel"
    )
    _await_active(lambda: kv.describe_stream(StreamARN=strm)["StreamInfo"]["Status"], "stream")
    kv.update_media_storage_configuration(
        ChannelARN=chan, MediaStorageConfiguration={"StreamARN": strm, "Status": "ENABLED"}
    )
    ctx.on_cleanup(
        _teardown(
            lambda a=chan: kv.update_media_storage_configuration(
                ChannelARN=a, MediaStorageConfiguration={"Status": "DISABLED"}
            ),
            "ResourceNotFoundException",
        )
    )
    return chan


def _viewer_client(ctx, kv, chan):
    listed = kv.get_signaling_channel_endpoint(
        ChannelARN=chan,
        SingleMasterChannelEndpointConfiguration={"Protocols": ["WEBRTC"], "Role": "VIEWER"},
    )["ResourceEndpointList"]
    hosts = [e["ResourceEndpoint"] for e in listed if e["Protocol"] == "WEBRTC"]
    assert len(hosts) == 1, f"expected one WEBRTC endpoint for the viewer role, got {listed!r}"
    return ctx.client("kinesis-video-webrtc-storage", endpoint_url=ctx.endpoint_url(hosts[0]))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A viewer join naming the channel's ARN with a letter after its numeric suffix is refused,
    the exact ARN joins, and the refused request takes no viewer slot of that channel.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_webrtc_JoinStorageSessionAsViewer.html
    """
    kv = ctx.client("kinesisvideo")
    chan = _storage_backed_channel(ctx, kv)
    viewer = _viewer_client(ctx, kv, chan)

    suffix = chan.rsplit("/", 1)[1]
    assert suffix.isdigit(), f"the channel ARN does not end in a numeric segment: {suffix!r}"
    off_pattern_arn = f"{chan}z"
    stem = ctx.unique_name("cam")

    got = _refusal(
        lambda: viewer.join_storage_session_as_viewer(channelArn=off_pattern_arn, clientId=f"{stem}-refused")
    )
    assert got == _BAD_BODY, f"a channelArn whose last segment is not all digits gave {got!r}"

    # The exact ARN joins with clientIds other than the refused one, and every slot is still free.
    for n in range(_VIEWER_CAP):
        viewer.join_storage_session_as_viewer(channelArn=chan, clientId=f"{stem}-{n}")
    full = _refusal(
        lambda: viewer.join_storage_session_as_viewer(channelArn=chan, clientId=f"{stem}-{_VIEWER_CAP}")
    )
    assert full == ("ClientLimitExceededException", _CAP_MESSAGE), (
        f"a fourth distinct viewer after {_VIEWER_CAP} joins gave {full!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
