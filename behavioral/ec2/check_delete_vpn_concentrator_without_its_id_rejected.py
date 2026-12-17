"""delete-vpn-concentrator-without-its-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-vpn-concentrator-without-its-id-rejected"
GROUP = "vpn-concentrator"
SERVICES = ["ec2"]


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


def _refusal(fn) -> tuple:
    """(code, message) of the refused call; a call that goes through fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _labels(kind: str, name: str) -> list:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]


def _budget(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _until(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done`` holds for its value; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _gateway_state(ec2, tgw_id: str) -> str:
    found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    return found[0]["State"] if found else "gone"


def _concentrator_state(ec2, vcn_id: str) -> str:
    try:
        found = ec2.describe_vpn_concentrators(VpnConcentratorIds=[vcn_id])["VpnConcentrators"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpnConcentratorID.NotFound":
            return "gone"
        raise
    return found[0]["State"] if found else "gone"


def _live_attachments(ec2, tgw_id: str) -> list:
    pages = ec2.get_paginator("describe_transit_gateway_attachments").paginate(
        Filters=[{"Name": "transit-gateway-id", "Values": [tgw_id]}])
    return [a["TransitGatewayAttachmentId"] for p in pages for a in p["TransitGatewayAttachments"]
            if a["State"] not in ("deleted", "failed", "rejected")]


def _drop_gateway(ec2, tgw_id: str) -> None:
    _until(lambda: _live_attachments(ec2, tgw_id), lambda a: a == [],
           "the transit gateway losing its attachments", 600.0)
    ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    _until(lambda: _gateway_state(ec2, tgw_id), lambda s: s in ("deleted", "gone"),
           "the transit gateway deleting", 600.0)


def _drop_concentrator(ec2, vcn_id: str) -> None:
    state = _until(lambda: _concentrator_state(ec2, vcn_id), lambda s: s != "pending",
                   "the concentrator leaving pending", 600.0)
    if state not in ("deleting", "deleted", "gone"):
        ec2.delete_vpn_concentrator(VpnConcentratorId=vcn_id)
    _until(lambda: _concentrator_state(ec2, vcn_id), lambda s: s in ("deleted", "gone"),
           "the concentrator deleting", 600.0)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteVpnConcentrator sent without VpnConcentratorId is refused with MissingParameter and
    leaves the concentrator available; the same call naming it deletes it.

    Reference: https://docs.aws.amazon.com/vpn/latest/s2svpn/delete-vpn-concentrator.html
    """
    ec2 = ctx.client("ec2")
    unchecked = ctx.client("ec2", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-vcn-")

    tgw_id = ec2.create_transit_gateway(
        Description=name, TagSpecifications=_labels("transit-gateway", name),
    )["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(_teardown(lambda: _drop_gateway(ec2, tgw_id),
                             "InvalidTransitGatewayID.NotFound"))
    assert re.fullmatch(r"tgw-[0-9a-f]{8,17}", tgw_id), f"unexpected gateway id shape {tgw_id!r}"
    gw = _until(lambda: _gateway_state(ec2, tgw_id), lambda s: s != "pending",
                "the transit gateway becoming available", _budget(ctx, 600.0))
    assert gw == "available", f"the transit gateway ended {gw!r}"

    vcn_id = ec2.create_vpn_concentrator(
        Type="ipsec.1", TransitGatewayId=tgw_id,
        TagSpecifications=_labels("vpn-concentrator", name),
    )["VpnConcentrator"]["VpnConcentratorId"]
    ctx.on_cleanup(_teardown(lambda: _drop_concentrator(ec2, vcn_id),
                             "InvalidVpnConcentratorID.NotFound"))
    assert re.fullmatch(r"vcn-[0-9a-f]{8,17}", vcn_id), f"unexpected concentrator id shape {vcn_id!r}"
    ready = _until(lambda: _concentrator_state(ec2, vcn_id), lambda s: s != "pending",
                   "the concentrator becoming available", _budget(ctx, 900.0))
    assert ready == "available", f"the concentrator ended {ready!r}"

    got = _refusal(lambda: unchecked.delete_vpn_concentrator())
    assert got == (
        "MissingParameter",
        "The request must include the VpnConcentratorId parameter. "
        "Add the required parameter and retry the request.",
    ), f"a delete naming no concentrator was answered {got!r}"

    after = [_concentrator_state(ec2, vcn_id) for _ in range(3)]
    assert after == ["available"] * 3, f"after the refused delete the concentrator reads {after!r}"

    done = ec2.delete_vpn_concentrator(VpnConcentratorId=vcn_id)
    assert done.get("Return") is True, f"deleting the concentrator by id answered {done!r}"
    final = _until(lambda: _concentrator_state(ec2, vcn_id), lambda s: s in ("deleted", "gone"),
                   "the concentrator deleting", _budget(ctx, 600.0))
    assert final in ("deleted", "gone"), f"the deleted concentrator reads {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
