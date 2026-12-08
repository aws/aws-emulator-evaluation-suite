"""stop-deleted-router-output-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-deleted-router-output-rejected"
GROUP = "state-machine"
SERVICES = ["mediaconnect"]

_SETTLED = {"STANDBY", "ERROR"}


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises naming the response."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _wait_budget(ctx, cap_s: float) -> float:
    return max(30.0, min(cap_s, ctx.time_left() - 60.0))


def _settle(ctx, read, label: str, want: set) -> str:
    """Poll ``read()`` for a state in ``want`` and return it; raise naming the last state seen."""
    deadline = time.monotonic() + _wait_budget(ctx, 180.0)
    seen = None
    while True:
        seen = read()
        if seen in want:
            return seen
        if time.monotonic() >= deadline:
            raise AssertionError(f"{label} stayed {seen!r}, never reached {sorted(want)!r}")
        time.sleep(2)


def _gone(ctx, read, label: str) -> None:
    """Poll ``read()`` until it raises NotFoundException; any other error or a timeout raises."""
    deadline = time.monotonic() + _wait_budget(ctx, 180.0)
    seen = None
    while True:
        try:
            seen = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"{label} still reads {seen!r} after its delete")
        time.sleep(2)


def _ni_state(mc, arn: str) -> str:
    return mc.get_router_network_interface(Arn=arn)["RouterNetworkInterface"]["State"]


def _out_state(mc, arn: str) -> str:
    return mc.get_router_output(Arn=arn)["RouterOutput"]["State"]


def _listed_arns(mc) -> set:
    pages = mc.get_paginator("list_router_outputs").paginate()
    return {o["Arn"] for page in pages for o in page["RouterOutputs"]}


def _await_listing(ctx, mc, arn: str, present: bool) -> None:
    """Poll ListRouterOutputs until ``arn`` is listed (``present``) or absent from every page."""
    deadline = time.monotonic() + _wait_budget(ctx, 120.0)
    while True:
        if (arn in _listed_arns(mc)) == present:
            return
        if time.monotonic() >= deadline:
            want = "list" if present else "drop"
            raise AssertionError(f"ListRouterOutputs did not {want} the router output in time")
        time.sleep(2)


def _masked(refusal, arn: str):
    """The refusal with the run-specific ARN masked, so the message is graded by its template."""
    code, message = refusal
    return code, (message or "").replace(arn, "{arn}")


def _drop_output(ctx, mc, arn: str) -> None:
    """Delete the output once it settles and wait until it reads not found."""
    try:
        _settle(ctx, lambda: _out_state(mc, arn), "router output", _SETTLED)
        mc.delete_router_output(Arn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    _gone(ctx, lambda: _out_state(mc, arn), "router output")


def _drop_interface(ctx, mc, arn: str) -> None:
    """Delete the network interface and wait until it reads not found."""
    try:
        mc.delete_router_network_interface(Arn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    _gone(ctx, lambda: _ni_state(mc, arn), "router network interface")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StopRouterOutput accepts an output that was never started and leaves it STANDBY, but once
    the output is deleted the same call is refused with NotFoundException and nothing returns.
    """
    mc = ctx.client("mediaconnect")

    ni = mc.create_router_network_interface(
        Name=ctx.unique_name("sim2real-stopidle-ni-"),
        Configuration={"Public": {"AllowRules": []}},
        Tags={"sim2real": CHECK},
    )["RouterNetworkInterface"]
    ni_arn = ni["Arn"]
    ctx.on_cleanup(lambda a=ni_arn: _drop_interface(ctx, mc, a))
    assert ni_arn.startswith(f"arn:aws:mediaconnect:{ctx.region}:{ctx.account}:routerNetworkInterface:"), (
        f"network interface ARN has an unexpected shape: {len(ni_arn)} chars"
    )
    ni_state = _settle(ctx, lambda: _ni_state(mc, ni_arn), "router network interface", {"ACTIVE"})
    assert ni_state == "ACTIVE", f"network interface settled as {ni_state!r}"

    name = ctx.unique_name("sim2real-stopidle-out-")
    created = mc.create_router_output(
        Name=name,
        Configuration={
            "Standard": {
                "NetworkInterfaceArn": ni_arn,
                "Protocol": "RTP",
                "ProtocolConfiguration": {
                    "Rtp": {"DestinationAddress": "192.0.2.10", "DestinationPort": 5004}
                },
            }
        },
        MaximumBitrate=5_000_000,
        RoutingScope="REGIONAL",
        Tier="OUTPUT_20",
        Tags={"sim2real": CHECK},
    )["RouterOutput"]
    out_arn = created["Arn"]
    ctx.on_cleanup(lambda a=out_arn: _drop_output(ctx, mc, a))
    assert out_arn.startswith(f"arn:aws:mediaconnect:{ctx.region}:{ctx.account}:routerOutput:"), (
        f"router output ARN has an unexpected shape: {len(out_arn)} chars"
    )
    assert len(out_arn.rsplit(":", 1)[1]) == 12, "router output id is not 12 characters"
    assert created["Name"] == name, f"create echoed name {created['Name']!r}, sent {name!r}"

    before = _settle(ctx, lambda: _out_state(mc, out_arn), "router output", _SETTLED)
    assert before == "STANDBY", f"a new router output settled as {before!r}, expected STANDBY"

    stopped = mc.stop_router_output(Arn=out_arn)
    assert (stopped["Arn"], stopped["Name"]) == (out_arn, name), (
        f"stop answered for another output: name {stopped['Name']!r}"
    )
    assert stopped["State"] == "STANDBY", f"stopping a STANDBY output answered {stopped['State']!r}"
    after = _settle(ctx, lambda: _out_state(mc, out_arn), "router output", _SETTLED)
    assert after == "STANDBY", f"after the accepted stop the output settled as {after!r}"

    _await_listing(ctx, mc, out_arn, present=True)

    mc.delete_router_output(Arn=out_arn)
    _gone(ctx, lambda: _out_state(mc, out_arn), "router output")

    want = ("NotFoundException", "Not found: {arn}")
    got = _masked(_refusal(lambda: mc.stop_router_output(Arn=out_arn)), out_arn)
    assert got == want, f"stopping the deleted router output answered {got!r}, expected {want!r}"

    gone = _masked(_refusal(lambda: mc.get_router_output(Arn=out_arn)), out_arn)
    assert gone == want, f"after the refused stop the output reads {gone!r}, expected {want!r}"
    _await_listing(ctx, mc, out_arn, present=False)



if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
