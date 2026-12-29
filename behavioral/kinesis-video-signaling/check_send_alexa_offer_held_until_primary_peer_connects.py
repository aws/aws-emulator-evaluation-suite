"""send-alexa-offer-held-until-primary-peer-connects."""
from __future__ import annotations

import asyncio
import base64
import json
import re
import time
from urllib.parse import urlencode, urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-alexa-offer-held-until-primary-peer-connects"
GROUP = "delivery"
SERVICES = ["kinesis-video-signaling"]

_MESSAGE_TTL_S = 120  # the largest MessageTtlSeconds a channel takes, so the held offer outlives the connect


def _delete_channel(kv, arn):
    try:
        kv.delete_signaling_channel(ChannelARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _wait_active(kv, arn, ctx):
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(120.0, left - 120.0))
    status = None
    while time.monotonic() < deadline:
        status = kv.describe_signaling_channel(ChannelARN=arn)["ChannelInfo"]["ChannelStatus"]
        if status == "ACTIVE":
            return
        time.sleep(1.5)
    raise AssertionError(f"signaling channel never became ACTIVE; last status {status!r}")


def _one_endpoint(kv, arn, protocol, role):
    listing = kv.get_signaling_channel_endpoint(
        ChannelARN=arn,
        SingleMasterChannelEndpointConfiguration={"Protocols": [protocol], "Role": role},
    )["ResourceEndpointList"]
    hits = [e["ResourceEndpoint"] for e in listing if e["Protocol"] == protocol]
    assert len(hits) == 1, f"expected one {protocol} endpoint for role {role}, got {listing!r}"
    return hits[0]


def _presign(ctx, url, arn):
    """A SigV4 query-signed connect URL for the channel, from the run's credentials."""
    from botocore.auth import SigV4QueryAuth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    req = AWSRequest(method="GET", url=url + "?" + urlencode({"X-Amz-ChannelARN": arn}))
    SigV4QueryAuth(creds, "kinesisvideo", ctx.region, expires=290).add_auth(req)
    return req.url


async def _first_offer(url, budget_s):
    """Connect as the channel's primary peer and return the first SDP_OFFER event it is handed."""
    import websockets

    deadline = time.monotonic() + budget_s
    async with websockets.connect(url, open_timeout=30) as sock:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(f"no SDP_OFFER reached the newly connected peer within {budget_s:.0f} s")
            try:
                raw = await asyncio.wait_for(sock.recv(), timeout=remaining)
            except asyncio.TimeoutError:
                continue
            if raw:
                event = json.loads(raw)
                if event.get("messageType") == "SDP_OFFER":
                    return event


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An Alexa offer sent while no primary peer is connected is accepted without an Answer, and the
    primary peer that connects afterwards receives that offer with its payload and sender id intact.
    """
    kv = ctx.client("kinesisvideo")
    channel = ctx.unique_name("sim2real-kvsig-held-")
    arn = kv.create_signaling_channel(
        ChannelName=channel,
        ChannelType="SINGLE_MASTER",
        SingleMasterConfiguration={"MessageTtlSeconds": _MESSAGE_TTL_S},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelARN"]
    ctx.on_cleanup(lambda a=arn: _delete_channel(kv, a))
    arn_form = rf"arn:[^:]+:kinesisvideo:{re.escape(ctx.region)}:{ctx.account}:channel/{re.escape(channel)}/[0-9]+"
    assert re.fullmatch(arn_form, arn), f"the new channel's ARN does not have the channel/<name>/<creation time> form: {arn!r}"
    _wait_active(kv, arn, ctx)

    https = _one_endpoint(kv, arn, "HTTPS", "VIEWER")
    wss = _one_endpoint(kv, arn, "WSS", "MASTER")
    assert urlparse(https).scheme == "https" and urlparse(https).hostname, (
        f"the endpoint is not a https:// URL with a host: {https!r}"
    )
    assert urlparse(wss).scheme == "wss" and urlparse(wss).hostname, (
        f"the endpoint is not a wss:// URL with a host: {wss!r}"
    )
    sig = ctx.client("kinesis-video-signaling", endpoint_url=ctx.endpoint_url(https))

    sender = ctx.unique_name("alexa-held-")
    offer = base64.b64encode(f"v=0 held offer from {sender}".encode()).decode()
    resp = sig.send_alexa_offer_to_master(ChannelARN=arn, SenderClientId=sender, MessagePayload=offer)
    assert "Answer" not in resp, (
        f"with no primary peer connected the response carried an Answer: {resp.get('Answer')!r}"
    )

    left = ctx.time_left()
    left = 300.0 if left is None else left
    event = asyncio.run(
        _first_offer(_presign(ctx, ctx.endpoint_url(wss, websocket=True), arn), max(10.0, min(90.0, left - 60.0)))
    )
    assert event["messagePayload"] == offer, (
        f"the held offer arrived with payload {event['messagePayload']!r}, expected {offer!r}"
    )
    assert event["senderClientId"] == sender, (
        f"the held offer arrived from senderClientId {event['senderClientId']!r}, expected {sender!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
