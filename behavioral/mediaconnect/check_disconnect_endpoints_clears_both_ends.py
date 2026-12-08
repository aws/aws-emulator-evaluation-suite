"""disconnect-endpoints-clears-both-ends."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disconnect-endpoints-clears-both-ends"
GROUP = "state-machine"
SERVICES = ["mediaconnect"]


def _wait_budget(ctx, cap: float = 180.0) -> float:
    """Seconds one wait may take: what the check has left minus a teardown reserve, floored."""
    return max(15.0, min(cap, ctx.time_left() - 90.0))


def _wait_for(ctx, read, done, what: str):
    """Re-read until ``done(value)`` holds; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _shaped(ctx, kind: str, arn: str) -> str:
    """Return ``arn`` after asserting it names a MediaConnect ``kind`` in this Region and account."""
    shape = rf"^arn:aws:mediaconnect:{re.escape(ctx.region)}:{ctx.account}:{kind}:[A-Za-z0-9-]+$"
    assert re.fullmatch(shape, arn), f"a new {kind} came back with an ARN of another shape ({len(arn)} chars)"
    return arn


def _absent(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return True
        raise
    return False


def _remove(ctx, delete, read, what: str):
    """A teardown that deletes, then waits until the read answers NotFoundException."""

    def run_undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        _wait_for(ctx, lambda: _absent(read), bool, f"{what} reading as not found")

    return run_undo


def _disconnect(mc, destination_arn: str, source_arn: str):
    def run_undo() -> None:
        try:
            mc.disconnect_endpoints(DestinationEndpointArn=destination_arn, SourceEndpointArn=source_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Connecting a router-output source endpoint to a router-input destination endpoint links
    both ends; DisconnectEndpoints clears the link at each end while both stay REGISTERED, the
    router output keeps its registered endpoint and is never routed or started."""
    mc = ctx.client("mediaconnect")
    label = {"sim2real": CHECK}

    output_name = ctx.unique_name("sim2real-behav-mcro-")
    output = mc.create_router_output(
        Name=output_name,
        Configuration={"SourceEndpoint": {"EndpointLifecycleManagement": "UNMANAGED",
                                          "DestinationTransitEncryption": {"Automatic": {}}}},
        MaximumBitrate=10_000_000, RoutingScope="REGIONAL", Tier="OUTPUT_20", Tags=label,
    )["RouterOutput"]
    output_arn = _shaped(ctx, "routerOutput", output["Arn"])
    ctx.on_cleanup(_remove(ctx, lambda: mc.delete_router_output(Arn=output_arn),
                           lambda: mc.get_router_output(Arn=output_arn), "router output"))

    input_name = ctx.unique_name("sim2real-behav-mcri-")
    router_input = mc.create_router_input(
        Name=input_name,
        Configuration={"DestinationEndpoint": {"EndpointLifecycleManagement": "UNMANAGED",
                                               "SourceTransitDecryption": {"Automatic": {}}}},
        MaximumBitrate=10_000_000, RoutingScope="REGIONAL", Tier="INPUT_20", Tags=label,
    )["RouterInput"]
    input_arn = _shaped(ctx, "routerInput", router_input["Arn"])
    ctx.on_cleanup(_remove(ctx, lambda: mc.delete_router_input(Arn=input_arn),
                           lambda: mc.get_router_input(Arn=input_arn), "router input"))

    _wait_for(ctx, lambda: mc.get_router_output(Arn=output_arn)["RouterOutput"]["State"],
              lambda s: s in ("STANDBY", "ERROR"), "router output settling")
    _wait_for(ctx, lambda: mc.get_router_input(Arn=input_arn)["RouterInput"]["State"],
              lambda s: s in ("STANDBY", "ERROR"), "router input settling")

    source = mc.register_source_endpoint(
        Description="router output under test",
        Configuration={"RouterOutput": {"RouterOutputArn": output_arn}}, Tags=label,
    )["SourceEndpoint"]
    source_arn = _shaped(ctx, "sourceEndpoint", source["Arn"])
    ctx.on_cleanup(_remove(ctx, lambda: mc.deregister_source_endpoint(Arn=source_arn),
                           lambda: mc.get_source_endpoint(Arn=source_arn), "source endpoint"))
    destination = mc.register_destination_endpoint(
        Description="router input under test",
        Configuration={"RouterInput": {"RouterInputArn": input_arn}}, Tags=label,
    )["DestinationEndpoint"]
    destination_arn = _shaped(ctx, "destinationEndpoint", destination["Arn"])
    ctx.on_cleanup(_remove(ctx, lambda: mc.deregister_destination_endpoint(Arn=destination_arn),
                           lambda: mc.get_destination_endpoint(Arn=destination_arn),
                           "destination endpoint"))

    mc.connect_endpoints(DestinationEndpointArn=destination_arn, SourceEndpointArn=source_arn)
    ctx.on_cleanup(_disconnect(mc, destination_arn, source_arn))
    src = _wait_for(ctx, lambda: mc.get_source_endpoint(Arn=source_arn)["SourceEndpoint"],
                    lambda e: e["ConnectionState"] == "CONNECTED", "source endpoint CONNECTED")
    dst = _wait_for(ctx, lambda: mc.get_destination_endpoint(Arn=destination_arn)["DestinationEndpoint"],
                    lambda e: e["ConnectionState"] == "CONNECTED", "destination endpoint CONNECTED")
    assert src["ConnectedDestinations"] == [destination_arn], (
        f"connected source lists destinations {src['ConnectedDestinations']!r}, expected only its own"
    )
    assert dst.get("ConnectedSource") == source_arn, (
        f"connected destination names source {dst.get('ConnectedSource')!r}, expected its own"
    )

    resp = mc.disconnect_endpoints(DestinationEndpointArn=destination_arn, SourceEndpointArn=source_arn)
    echoed = {k: resp[k] for k in ("DestinationEndpointArn", "DestinationEndpointName",
                                    "SourceEndpointArn", "SourceEndpointName")}
    assert echoed == {"DestinationEndpointArn": destination_arn, "DestinationEndpointName": input_name,
                      "SourceEndpointArn": source_arn, "SourceEndpointName": output_name}, (
        f"DisconnectEndpoints answered {echoed!r}; expected both ARNs and the router resources' names"
    )

    _wait_for(ctx, lambda: mc.get_source_endpoint(Arn=source_arn)["SourceEndpoint"]["ConnectionState"],
              lambda s: s == "DISCONNECTED", "source endpoint DISCONNECTED")
    _wait_for(ctx, lambda: mc.get_destination_endpoint(Arn=destination_arn)["DestinationEndpoint"]["ConnectionState"],
              lambda s: s == "DISCONNECTED", "destination endpoint DISCONNECTED")

    sources = mc.batch_get_source_endpoint(Arns=[source_arn])
    assert sources["Errors"] == [], f"batch read of a registered source reported errors {sources['Errors']!r}"
    after_src = [(e["Arn"], e["RegistrationState"], e["ConnectionState"], e["ConnectedDestinations"])
                 for e in sources["SourceEndpoints"]]
    assert after_src == [(source_arn, "REGISTERED", "DISCONNECTED", [])], (
        f"disconnected source endpoint reads {after_src!r}; expected REGISTERED, DISCONNECTED, no destinations"
    )
    destinations = mc.batch_get_destination_endpoint(Arns=[destination_arn])
    assert destinations["Errors"] == [], (
        f"batch read of a registered destination reported errors {destinations['Errors']!r}"
    )
    after_dst = [(e["Arn"], e["RegistrationState"], e["ConnectionState"], e.get("ConnectedSource"))
                 for e in destinations["DestinationEndpoints"]]
    assert after_dst == [(destination_arn, "REGISTERED", "DISCONNECTED", None)], (
        f"disconnected destination endpoint reads {after_dst!r}; expected REGISTERED, DISCONNECTED, no source"
    )

    outputs = mc.batch_get_router_output(Arns=[output_arn])
    assert outputs["Errors"] == [], f"batch read of the router output reported errors {outputs['Errors']!r}"
    after_out = [(o["Arn"], o["State"], o["RoutedState"], o.get("AssociatedSourceEndpointArns"))
                 for o in outputs["RouterOutputs"]]
    assert after_out == [(output_arn, "STANDBY", "UNROUTED", [source_arn])], (
        f"router output reads {after_out!r} after disconnect; expected STANDBY, UNROUTED, "
        "still associated with its registered source endpoint"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
