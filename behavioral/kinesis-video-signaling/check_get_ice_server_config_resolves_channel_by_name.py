"""get-ice-server-config-resolves-channel-by-name."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-ice-server-config-resolves-channel-by-name"
GROUP = "overly-permissive"
SERVICES = ["kinesis-video-signaling"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> dict:
    """The status, code and message ``fn`` is refused with; a success raises, naming its answer."""
    try:
        result = fn()
    except ClientError as exc:
        return {
            "status": exc.response["ResponseMetadata"]["HTTPStatusCode"],
            "code": exc.response["Error"]["Code"],
            "message": exc.response["Error"].get("Message"),
        }
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _rewrite(arn: str, *, region: str | None = None, kind: str | None = None,
             name: str | None = None, stamp: str | None = None) -> str:
    """``arn`` with its Region, resource type, channel name or creation-time segment replaced."""
    head, resource = arn.split(":", 5)[:5], arn.split(":", 5)[5]
    kind_part, name_part, stamp_part = resource.split("/")
    if region is not None:
        head[3] = region
    return ":".join(head) + ":" + "/".join(
        [kind or kind_part, name or name_part, stamp or stamp_part]
    )


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetIceServerConfig finds the channel by the channel name in its ARN: an ARN whose Region,
    resource-type or creation-time segment differs from the channel's still returns its ICE servers,
    while one that changes only the channel name is not found."""
    kv = ctx.client("kinesisvideo")
    name = ctx.unique_name("sim2real-kvsig-arnseg-")
    arn = kv.create_signaling_channel(ChannelName=name, ChannelType="SINGLE_MASTER")["ChannelARN"]
    ctx.on_cleanup(
        _teardown(lambda: kv.delete_signaling_channel(ChannelARN=arn), "ResourceNotFoundException")
    )
    arn_shape = (
        rf"arn:aws:kinesisvideo:{re.escape(ctx.region)}:{ctx.account}:channel/{re.escape(name)}/\d+"
    )
    assert re.fullmatch(arn_shape, arn), (
        f"ChannelARN is not this Region's and account's channel ARN for the name sent "
        f"({len(arn)} characters, {arn.count(':')} colons)"
    )
    deadline = time.monotonic() + min(90.0, (ctx.time_left() or 900.0) / 3)
    status = None
    while status != "ACTIVE":
        assert time.monotonic() < deadline, f"channel did not become ACTIVE; last status {status!r}"
        time.sleep(2)
        status = kv.describe_signaling_channel(ChannelARN=arn)["ChannelInfo"]["ChannelStatus"]

    resp = kv.get_signaling_channel_endpoint(
        ChannelARN=arn,
        SingleMasterChannelEndpointConfiguration={"Protocols": ["HTTPS"], "Role": "VIEWER"},
    )
    https = [e["ResourceEndpoint"] for e in resp["ResourceEndpointList"] if e["Protocol"] == "HTTPS"]
    assert len(https) == 1, f"expected one HTTPS endpoint, got {len(https)}"
    mismatch = ctx.published_url_mismatch(https[0], labels=("kinesisvideo", ctx.region))
    assert mismatch is None, f"the channel's HTTPS signaling endpoint is unusable: {mismatch}"
    sig = ctx.client("kinesis-video-signaling", endpoint_url=ctx.endpoint_url(https[0]))

    exact = sig.get_ice_server_config(ChannelARN=arn)["IceServerList"]
    assert exact, "the channel's exact ARN returned no ICE servers"

    other_region = "eu-west-1" if ctx.region != "eu-west-1" else "us-east-1"
    variants = {
        "another Region": _rewrite(arn, region=other_region),
        "resource type 'stream'": _rewrite(arn, kind="stream"),
        "creation time '1'": _rewrite(arn, stamp="1"),
    }
    for label, variant in variants.items():
        assert variant != arn, f"the {label} variant did not change the ARN"
        servers = sig.get_ice_server_config(ChannelARN=variant)["IceServerList"]
        assert len(servers) == len(exact), (
            f"an ARN with {label} returned {len(servers)} ICE servers; the exact ARN returned {len(exact)}"
        )
        for server in servers:
            assert server["Uris"] and server["Username"] and server["Password"], (
                f"an ICE server for the ARN with {label} lacks URIs or credentials: {sorted(server)}"
            )

    missing = ctx.unique_name("sim2real-kvsig-absent-")
    err = _refusal(lambda: sig.get_ice_server_config(ChannelARN=_rewrite(arn, name=missing)))
    expected = {"status": 404, "code": "ResourceNotFoundException",
                "message": f"{missing} channel does not exist !"}
    assert err == expected, f"an ARN naming a never-created channel: expected {expected!r}, got {err!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
