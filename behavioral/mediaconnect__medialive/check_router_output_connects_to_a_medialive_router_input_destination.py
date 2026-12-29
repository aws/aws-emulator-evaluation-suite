"""router-output-connects-to-a-medialive-router-input-destination."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "router-output-connects-to-a-medialive-router-input-destination"
GROUP = "router-output"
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


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A router output of type MediaLive input that names a MEDIACONNECT_ROUTER input connects to
    it: MediaLive lists that output on the input's destination until an update drops the ARN.

    Reference: https://docs.aws.amazon.com/mediaconnect/latest/ug/integrate-eml-with-router.html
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
    zone = zones[0]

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
    before = _destination_output(ml, input_id)
    assert before == [None], f"the new input's destinations name router outputs {before!r}"

    out_name = ctx.unique_name("sim2real-xsvc-rtrout-")
    out_arn = mc.create_router_output(
        Name=out_name,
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

    state = _until(lambda: _output_state(mc, out_arn), lambda s: s not in {"CREATING", "UPDATING"},
                   _cap(ctx, 180.0))
    assert state == "STANDBY", f"the router output settled at {state!r}, expected 'STANDBY'"
    read = mc.get_router_output(Arn=out_arn)["RouterOutput"]
    conf = read["Configuration"].get("MediaLiveInput", {})
    assert read["OutputType"] == "MEDIALIVE_INPUT", f"output type read back {read['OutputType']!r}"
    assert conf.get("MediaLiveInputArn") == input_arn, "the router output does not name the input"
    assert conf.get("MediaLivePipelineId") == "PIPELINE_0", (
        f"the router output names pipeline {conf.get('MediaLivePipelineId')!r}"
    )

    linked = _until(lambda: _destination_output(ml, input_id), lambda d: d == [out_arn],
                    _cap(ctx, 120.0))
    assert linked == [out_arn], (
        f"the input's destination names {linked!r}, expected the connected router output"
    )

    _disconnect(mc, out_arn)
    after = _until(lambda: _destination_output(ml, input_id), lambda d: d == [None], _cap(ctx, 120.0))
    assert after == [None], f"after the disconnecting update the destination names {after!r}"
    state = _settled(mc, out_arn, _cap(ctx, 180.0))
    assert state == "STANDBY", f"the disconnected router output settled at {state!r}"
    kept = mc.get_router_output(Arn=out_arn)["RouterOutput"]
    conf = kept["Configuration"].get("MediaLiveInput", {})
    assert kept["OutputType"] == "MEDIALIVE_INPUT", (
        f"the disconnected output's type read back {kept['OutputType']!r}"
    )
    assert not conf.get("MediaLiveInputArn"), "the disconnected router output still names the input"

    _delete_router_output(mc, out_arn)
    gone = _input_state(ml, input_id)
    assert gone == "DETACHED", f"the input reads {gone!r} once its router output is deleted"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
