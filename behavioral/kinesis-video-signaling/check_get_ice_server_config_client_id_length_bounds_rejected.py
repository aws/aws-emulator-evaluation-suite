"""get-ice-server-config-client-id-length-bounds-rejected."""
from __future__ import annotations

import re
import time
from urllib.parse import urlparse

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-ice-server-config-client-id-length-bounds-rejected"
GROUP = "validation"
SERVICES = ["kinesis-video-signaling"]

_CLIENT_ID_MAX = 256
_BODY_CODE = "com.amazon.kinesis.video.v20170930.InvalidArgumentException"
_BODY_MESSAGE = "Invalid request body"
_URI_SCHEMES = ("turn:", "turns:", "stun:")


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an accepted call raises, quoting the response."""
    try:
        resp = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    resp.pop("ResponseMetadata", None)
    raise AssertionError(f"expected the request to be refused, but it was accepted: {resp!r}")


def _await_active(kv, arn, ctx):
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(120.0, left - 60.0))
    status = None
    while time.monotonic() < deadline:
        status = kv.describe_signaling_channel(ChannelARN=arn)["ChannelInfo"]["ChannelStatus"]
        if status == "ACTIVE":
            return
        time.sleep(1.5)
    raise AssertionError(f"signaling channel never became ACTIVE; last status {status!r}")


def _delete_channel(kv, arn):
    try:
        kv.delete_signaling_channel(ChannelARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _servers(resp):
    """Assert every ICE server carries TURN/STUN URIs, a positive TTL and non-empty credentials."""
    servers = resp["IceServerList"]
    assert isinstance(servers, list) and servers, f"expected a non-empty ICE server list, got {servers!r}"
    relays = [u for srv in servers for u in (srv.get("Uris") or []) if str(u).startswith(("turn:", "turns:"))]
    assert relays, f"no ICE server carries a turn: or turns: URI: {[srv.get('Uris') for srv in servers]!r}"
    for srv in servers:
        uris = srv.get("Uris")
        assert isinstance(uris, list) and uris, f"an ICE server's Uris is not a non-empty list: {uris!r}"
        for uri in uris:
            assert isinstance(uri, str) and uri.startswith(_URI_SCHEMES), (
                f"an ICE server URI has no turn:/turns:/stun: scheme: {uri!r}"
            )
        ttl = srv.get("Ttl")
        assert isinstance(ttl, int) and not isinstance(ttl, bool) and ttl > 0, (
            f"an ICE server's Ttl is not a positive integer: {ttl!r}"
        )
        for field in ("Username", "Password"):
            value = srv.get(field)
            assert isinstance(value, str) and value, (
                f"an ICE server's {field} is not a non-empty string (type {type(value).__name__})"
            )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetIceServerConfig serves TURN credentials for a ClientId of exactly 256 characters and refuses
    one of 257 characters, and an empty one, as an invalid request body, on the same channel.
    """
    kv = ctx.client("kinesisvideo")
    channel = ctx.unique_name("sim2real-kvsig-cidlen-")
    arn = kv.create_signaling_channel(
        ChannelName=channel,
        ChannelType="SINGLE_MASTER",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelARN"]
    ctx.on_cleanup(lambda a=arn: _delete_channel(kv, a))
    arn_form = rf"arn:[^:]+:kinesisvideo:{re.escape(ctx.region)}:{ctx.account}:channel/{re.escape(channel)}/[0-9]+"
    assert re.fullmatch(arn_form, arn), f"the new channel's ARN does not have the channel/<name>/<creation time> form: {arn!r}"
    _await_active(kv, arn, ctx)

    listing = kv.get_signaling_channel_endpoint(
        ChannelARN=arn,
        SingleMasterChannelEndpointConfiguration={"Protocols": ["HTTPS"], "Role": "VIEWER"},
    )["ResourceEndpointList"]
    https = [e["ResourceEndpoint"] for e in listing if e["Protocol"] == "HTTPS"]
    assert len(https) == 1, f"expected one HTTPS endpoint for the viewer role, got {listing!r}"
    parsed = urlparse(https[0])
    assert parsed.scheme == "https" and parsed.hostname, f"the HTTPS endpoint is not an https:// URL with a host: {https[0]!r}"
    # Client-side validation off, so the empty and over-long values reach the service.
    sig = ctx.client(
        "kinesis-video-signaling",
        endpoint_url=ctx.endpoint_url(https[0]),
        config=Config(parameter_validation=False),
    )

    at_limit = "v" * _CLIENT_ID_MAX
    _servers(sig.get_ice_server_config(ChannelARN=arn, ClientId=at_limit))

    over = _refusal(lambda: sig.get_ice_server_config(ChannelARN=arn, ClientId=at_limit + "v"))
    assert over == (_BODY_CODE, _BODY_MESSAGE), (
        f"a {_CLIENT_ID_MAX + 1}-character ClientId: expected {(_BODY_CODE, _BODY_MESSAGE)!r}, got {over!r}"
    )

    empty = _refusal(lambda: sig.get_ice_server_config(ChannelARN=arn, ClientId=""))
    assert empty == (_BODY_CODE, _BODY_MESSAGE), (
        f"an empty ClientId: expected {(_BODY_CODE, _BODY_MESSAGE)!r}, got {empty!r}"
    )

    # The refusals left the channel serving: the one-character neighbour of the empty value works.
    _servers(sig.get_ice_server_config(ChannelARN=arn, ClientId="v"))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
