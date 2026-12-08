"""connect-endpoints-unregistered-source-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connect-endpoints-unregistered-source-rejected"
GROUP = "validation"
SERVICES = ["mediaconnect"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _settle(ctx, read, done, what: str):
    """Poll ``read`` until ``done`` accepts it, within what the check has left (floor 15 s)."""
    deadline = time.monotonic() + max(15.0, min(180.0, ctx.time_left() - 90.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _arn_of(ctx, kind: str, arn: str) -> str:
    """Assert ``arn`` is a MediaConnect ARN of ``kind`` in this Region and account; return it."""
    pattern = rf"^arn:aws:mediaconnect:{re.escape(ctx.region)}:{ctx.account}:{kind}:[A-Za-z0-9-]+$"
    assert re.fullmatch(pattern, arn), f"the {kind} ARN does not have the documented shape ({len(arn)} chars)"
    return arn


def _gone(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return True
        raise
    return False


def _undo(ctx, delete, read, what: str):
    """Delete (not-found means already gone), then wait for the read to answer not-found."""

    def run_undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        _settle(ctx, lambda: _gone(read), bool, f"{what} gone")

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ConnectEndpoints naming a source endpoint ARN that was never registered is refused with
    NotFoundException and leaves the destination unconnected; the same call naming the
    registered source endpoint then connects both ends."""
    mc = ctx.client("mediaconnect")
    label = {"sim2real": CHECK}

    out_arn = _arn_of(ctx, "routerOutput", mc.create_router_output(
        Name=ctx.unique_name("sim2real-behav-mcout-"),
        Configuration={"SourceEndpoint": {"EndpointLifecycleManagement": "UNMANAGED",
                                          "DestinationTransitEncryption": {"Automatic": {}}}},
        MaximumBitrate=10_000_000, RoutingScope="REGIONAL", Tier="OUTPUT_20", Tags=label,
    )["RouterOutput"]["Arn"])
    ctx.on_cleanup(_undo(ctx, lambda: mc.delete_router_output(Arn=out_arn),
                         lambda: mc.get_router_output(Arn=out_arn), "router output"))
    in_arn = _arn_of(ctx, "routerInput", mc.create_router_input(
        Name=ctx.unique_name("sim2real-behav-mcin-"),
        Configuration={"DestinationEndpoint": {"EndpointLifecycleManagement": "UNMANAGED",
                                               "SourceTransitDecryption": {"Automatic": {}}}},
        MaximumBitrate=10_000_000, RoutingScope="REGIONAL", Tier="INPUT_20", Tags=label,
    )["RouterInput"]["Arn"])
    ctx.on_cleanup(_undo(ctx, lambda: mc.delete_router_input(Arn=in_arn),
                         lambda: mc.get_router_input(Arn=in_arn), "router input"))
    _settle(ctx, lambda: mc.get_router_output(Arn=out_arn)["RouterOutput"]["State"],
            lambda s: s != "CREATING", "router output out of CREATING")
    _settle(ctx, lambda: mc.get_router_input(Arn=in_arn)["RouterInput"]["State"],
            lambda s: s != "CREATING", "router input out of CREATING")

    src_arn = _arn_of(ctx, "sourceEndpoint", mc.register_source_endpoint(
        Configuration={"RouterOutput": {"RouterOutputArn": out_arn}}, Tags=label,
    )["SourceEndpoint"]["Arn"])
    ctx.on_cleanup(_undo(ctx, lambda: mc.deregister_source_endpoint(Arn=src_arn),
                         lambda: mc.get_source_endpoint(Arn=src_arn), "source endpoint"))
    dst_arn = _arn_of(ctx, "destinationEndpoint", mc.register_destination_endpoint(
        Configuration={"RouterInput": {"RouterInputArn": in_arn}}, Tags=label,
    )["DestinationEndpoint"]["Arn"])
    ctx.on_cleanup(_undo(ctx, lambda: mc.deregister_destination_endpoint(Arn=dst_arn),
                         lambda: mc.get_destination_endpoint(Arn=dst_arn), "destination endpoint"))

    # Same partition, Region and account as the registered source; only the 12-character id differs.
    stranger = src_arn.rsplit(":", 1)[0] + ":" + uuid.uuid4().hex[:12]
    code, message = _refusal(
        lambda: mc.connect_endpoints(DestinationEndpointArn=dst_arn, SourceEndpointArn=stranger)
    )
    masked = message.replace(stranger, "<source-endpoint-arn>")
    assert (code, masked) == ("NotFoundException", "Not found: <source-endpoint-arn>"), (
        f"connecting an unregistered source answered {code!r} with message template {masked!r}"
    )

    dst = mc.get_destination_endpoint(Arn=dst_arn)["DestinationEndpoint"]
    assert (dst["ConnectionState"], dst.get("ConnectedSource")) == ("DISCONNECTED", None), (
        f"after the refused connect the destination reads {dst['ConnectionState']!r} "
        f"with source {dst.get('ConnectedSource')!r}; expected DISCONNECTED with none"
    )
    src = mc.get_source_endpoint(Arn=src_arn)["SourceEndpoint"]
    assert (src["ConnectionState"], src["ConnectedDestinations"]) == ("DISCONNECTED", []), (
        f"after the refused connect the registered source reads {src['ConnectionState']!r} "
        f"with destinations {src['ConnectedDestinations']!r}; expected DISCONNECTED with none"
    )

    mc.connect_endpoints(DestinationEndpointArn=dst_arn, SourceEndpointArn=src_arn)
    ctx.on_cleanup(lambda: mc.disconnect_endpoints(DestinationEndpointArn=dst_arn, SourceEndpointArn=src_arn))
    dst = _settle(ctx, lambda: mc.get_destination_endpoint(Arn=dst_arn)["DestinationEndpoint"],
                  lambda e: e["ConnectionState"] == "CONNECTED", "destination CONNECTED")
    assert dst.get("ConnectedSource") == src_arn, (
        f"the destination connected to {dst.get('ConnectedSource')!r}, not the registered source"
    )
    src = _settle(ctx, lambda: mc.get_source_endpoint(Arn=src_arn)["SourceEndpoint"],
                  lambda e: e["ConnectionState"] == "CONNECTED", "source CONNECTED")
    assert src["ConnectedDestinations"] == [dst_arn], (
        f"the connected source lists destinations {src['ConnectedDestinations']!r}, expected its own only"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
