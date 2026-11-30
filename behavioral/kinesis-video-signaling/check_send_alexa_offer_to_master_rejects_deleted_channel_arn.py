"""send-alexa-offer-to-master-rejects-deleted-channel-arn."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-alexa-offer-to-master-rejects-deleted-channel-arn"
GROUP = "rejection"
SERVICES = ["kinesis-video-signaling"]

# The shortest allowed message TTL keeps an offer with no peer connected short.
_OFFER_TTL_S = 5


def _refusal(fn):
    """(code, message, status) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the offer to be refused, but it was accepted: {result!r}")


def _create_channel(ctx, kv, name):
    arn = kv.create_signaling_channel(
        ChannelName=name,
        ChannelType="SINGLE_MASTER",
        SingleMasterConfiguration={"MessageTtlSeconds": _OFFER_TTL_S},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelARN"]
    ctx.on_cleanup(lambda a=arn: _delete_channel(kv, a))
    return arn


def _delete_channel(kv, arn):
    """Delete the channel; a channel already gone or deleting is not an error."""
    try:
        kv.delete_signaling_channel(ChannelARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_gone(kv, arn)


def _wait_active(kv, arn, budget_s=90.0):
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        status = kv.describe_signaling_channel(ChannelARN=arn)["ChannelInfo"]["ChannelStatus"]
        if status == "ACTIVE":
            return
        time.sleep(1.5)
    raise AssertionError(f"channel never reached ACTIVE within {budget_s}s; last status {status!r}")


def _wait_gone(kv, arn, budget_s=90.0):
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        try:
            status = kv.describe_signaling_channel(ChannelARN=arn)["ChannelInfo"]["ChannelStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(1.5)
    raise AssertionError(f"deleted channel still described after {budget_s}s; status {status!r}")


def _https_endpoint(kv, arn):
    entries = kv.get_signaling_channel_endpoint(
        ChannelARN=arn,
        SingleMasterChannelEndpointConfiguration={"Protocols": ["HTTPS"], "Role": "VIEWER"},
    )["ResourceEndpointList"]
    urls = [e["ResourceEndpoint"] for e in entries if e["Protocol"] == "HTTPS"]
    assert len(urls) == 1, f"expected one HTTPS endpoint, got {entries!r}"
    return urls[0]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SendAlexaOfferToMaster accepts an offer for a live channel, refuses the same ARN with 404
    ResourceNotFoundException once the channel is deleted, keeps refusing that stale ARN after a
    channel of the same name is recreated, and accepts the recreated channel's own ARN."""
    kv = ctx.client("kinesisvideo")
    name = ctx.unique_name("sim2real-kvsig-gone-")
    offer = base64.b64encode(b"v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\n").decode()
    sender = "alexa-display-1"

    first_arn = _create_channel(ctx, kv, name)
    _wait_active(kv, first_arn)
    sig = ctx.client("kinesis-video-signaling", endpoint_url=ctx.endpoint_url(_https_endpoint(kv, first_arn)))

    live = sig.send_alexa_offer_to_master(ChannelARN=first_arn, SenderClientId=sender, MessagePayload=offer)
    assert live["ResponseMetadata"]["HTTPStatusCode"] == 200, f"offer to a live channel: {live!r}"
    assert "Answer" not in live, f"no peer is connected, yet an Answer came back: {live!r}"

    kv.delete_signaling_channel(ChannelARN=first_arn)
    _wait_gone(kv, first_arn)

    got = _refusal(
        lambda: sig.send_alexa_offer_to_master(ChannelARN=first_arn, SenderClientId=sender, MessagePayload=offer)
    )
    assert got == ("ResourceNotFoundException", f"{name} channel does not exist !", 404), (
        f"offer to the deleted channel's ARN: {got!r}"
    )

    second_arn = _create_channel(ctx, kv, name)
    _wait_active(kv, second_arn)
    assert second_arn != first_arn, "a recreated channel reused the deleted channel's ARN"

    stale = _refusal(
        lambda: sig.send_alexa_offer_to_master(ChannelARN=first_arn, SenderClientId=sender, MessagePayload=offer)
    )
    assert stale == ("ResourceNotFoundException", f"{name} channel does not exist !", 404), (
        f"offer to the stale ARN once a channel of the same name exists again: {stale!r}"
    )

    sig2 = ctx.client("kinesis-video-signaling", endpoint_url=ctx.endpoint_url(_https_endpoint(kv, second_arn)))
    fresh = sig2.send_alexa_offer_to_master(ChannelARN=second_arn, SenderClientId=sender, MessagePayload=offer)
    assert fresh["ResponseMetadata"]["HTTPStatusCode"] == 200, f"offer to the recreated channel: {fresh!r}"
    assert "Answer" not in fresh, f"no peer is connected, yet an Answer came back: {fresh!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
