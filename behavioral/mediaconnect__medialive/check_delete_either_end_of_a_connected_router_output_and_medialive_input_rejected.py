"""delete-either-end-of-a-connected-router-output-and-medialive-input-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-either-end-of-a-connected-router-output-and-medialive-input-rejected"
GROUP = "router-output-connection"
SERVICES = ["mediaconnect", "medialive"]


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


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _until(read, done, budget_s: float):
    """Poll ``read()`` until ``done(value)`` or the budget ends; return the last value."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value) and time.monotonic() < deadline:
        time.sleep(2)
        value = read()
    return value


def _input_state(ml, input_id: str) -> str:
    try:
        return ml.describe_input(InputId=input_id)["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "DELETED"
        raise


def _delete_input(ml, input_id: str) -> None:
    if _input_state(ml, input_id) != "DELETED":
        try:
            ml.delete_input(InputId=input_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    state = _until(lambda: _input_state(ml, input_id), lambda s: s == "DELETED", 240.0)
    if state != "DELETED":
        raise AssertionError(f"input still {state!r} after 240 s of waiting for its delete")


def _output_state(mc, arn: str) -> str:
    try:
        return mc.get_router_output(Arn=arn)["RouterOutput"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "GONE"
        raise


_AUTOMATIC = {"EncryptionKeyType": "AUTOMATIC", "EncryptionKeyConfiguration": {"Automatic": {}}}


def _connected_input(mc, arn: str):
    conf = mc.get_router_output(Arn=arn)["RouterOutput"]["Configuration"]
    return conf.get("MediaLiveInput", {}).get("MediaLiveInputArn")


def _disconnect(mc, arn: str) -> None:
    """Keep the MediaLive input configuration but drop its input ARN and pipeline."""
    mc.update_router_output(
        Arn=arn, Configuration={"MediaLiveInput": {"DestinationTransitEncryption": _AUTOMATIC}}
    )


def _settled(mc, arn: str, budget_s: float) -> str:
    return _until(lambda: _output_state(mc, arn), lambda s: s in {"STANDBY", "ERROR", "GONE"},
                  budget_s)


def _delete_router_output(mc, arn: str) -> None:
    """Disconnect the router output from its input, delete it, and wait until it reads NotFound."""
    state = _settled(mc, arn, 180.0)
    if state != "GONE" and _connected_input(mc, arn):
        _disconnect(mc, arn)
        state = _settled(mc, arn, 180.0)
        linked = _until(lambda: _connected_input(mc, arn), lambda a: not a, 120.0)
        if linked:
            raise AssertionError("router output still connected 120 s after its disconnect")
    if state != "GONE":
        try:
            mc.delete_router_output(Arn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    state = _until(lambda: _output_state(mc, arn), lambda s: s == "GONE", 180.0)
    if state != "GONE":
        raise AssertionError(f"router output still {state!r} 180 s after its delete")


def _destination_output(ml, input_id: str):
    """The router output each destination names; an unconnected one names none."""
    dests = (ml.describe_input(InputId=input_id).get("RouterSettings") or {}).get("Destinations", [])
    return [d.get("RouterOutputArn") or None for d in dests]


def _error(fn) -> tuple:
    """(Error.Code, Error.Message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While a router output is connected to a MediaLive input, deleting the output and deleting
    the input are both refused and both stay; once disconnected, the same deletes succeed.

    Reference: https://docs.aws.amazon.com/mediaconnect/latest/api/API_MediaLiveInputRouterOutputConfiguration.html
    """
    ec2 = ctx.client("ec2")
    mc = ctx.client("mediaconnect")
    ml = ctx.client("medialive")

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert zones, f"no available Availability Zone in {ctx.region}"
    zone = zones[-1]

    created = ml.create_input(
        Name=ctx.unique_name("sim2real-xsvc-rtrin-"),
        Type="MEDIACONNECT_ROUTER",
        RouterSettings={"Destinations": [{"AvailabilityZoneName": zone}], "EncryptionType": "AUTOMATIC"},
        Tags={"sim2real": CHECK},
    )["Input"]
    input_id, input_arn = created["Id"], created["Arn"]
    ctx.on_cleanup(lambda: _delete_input(ml, input_id))
    assert re.fullmatch(r"[0-9]+", input_id), "the new input's id is not numeric"
    assert input_arn == f"arn:aws:medialive:{ctx.region}:{ctx.account}:input:{input_id}", (
        "the new input's ARN is not the MediaLive input ARN built from its id"
    )
    state = _until(lambda: _input_state(ml, input_id), lambda s: s != "CREATING", _cap(ctx, 180.0))
    assert state == "DETACHED", f"the router input settled at {state!r}, expected 'DETACHED'"

    out_arn = mc.create_router_output(
        Name=ctx.unique_name("sim2real-xsvc-rtrout-"),
        Configuration={
            "MediaLiveInput": {
                "MediaLiveInputArn": input_arn,
                "MediaLivePipelineId": "PIPELINE_0",
                "DestinationTransitEncryption": _AUTOMATIC,
            }
        },
        MaximumBitrate=10_000_000,
        RoutingScope="REGIONAL",
        Tier="OUTPUT_20",
        AvailabilityZone=zone,
        Tags={"sim2real": CHECK},
    )["RouterOutput"]["Arn"]
    ctx.on_cleanup(lambda: _delete_router_output(mc, out_arn))
    assert re.fullmatch(
        rf"arn:aws:mediaconnect:{ctx.region}:{ctx.account}:routerOutput:[a-z0-9]{{12}}", out_arn
    ), "the new router output's ARN is not a MediaConnect router output ARN of this account"
    state = _settled(mc, out_arn, _cap(ctx, 180.0))
    assert state == "STANDBY", f"the router output settled at {state!r}, expected 'STANDBY'"
    linked = _until(lambda: _destination_output(ml, input_id), lambda d: d == [out_arn],
                    _cap(ctx, 120.0))
    assert linked == [out_arn], f"the input's destination names {linked!r}, expected the output"

    code, message = _error(lambda: mc.delete_router_output(Arn=out_arn))
    assert code == "BadRequestException", f"deleting the connected router output gave {code!r}"
    assert message == (
        "Validation failed:\nCannot delete a Router Output while it is connected to a MediaLive "
        "Input. First update the Router Output to break the connection and then try again."
    ), f"deleting the connected router output was refused with {message!r}"

    code, message = _error(lambda: ml.delete_input(InputId=input_id))
    assert code == "ConflictException", f"deleting the connected input gave {code!r}"
    assert message == (
        f"The MediaConnect Router output {out_arn} is still connected to this input. "
        "Disconnect the output and try again."
    ), f"deleting the connected input was refused with a different message: {message!r}"

    assert _connected_input(mc, out_arn) == input_arn, "the refused delete disconnected the output"
    kept = _input_state(ml, input_id)
    assert kept == "DETACHED", f"after the refused delete the input reads {kept!r}"
    assert _destination_output(ml, input_id) == [out_arn], "the refused delete cleared the destination"

    _disconnect(mc, out_arn)
    after = _until(lambda: _destination_output(ml, input_id), lambda d: d == [None], _cap(ctx, 120.0))
    assert after == [None], f"after the disconnecting update the destination names {after!r}"
    _settled(mc, out_arn, _cap(ctx, 180.0))

    ml.delete_input(InputId=input_id)
    state = _until(lambda: _input_state(ml, input_id), lambda s: s == "DELETED", _cap(ctx, 240.0))
    assert state == "DELETED", f"the disconnected input settled at {state!r}, expected 'DELETED'"
    mc.delete_router_output(Arn=out_arn)
    state = _until(lambda: _output_state(mc, out_arn), lambda s: s == "GONE", _cap(ctx, 180.0))
    assert state == "GONE", f"the disconnected router output still reads {state!r} after its delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
