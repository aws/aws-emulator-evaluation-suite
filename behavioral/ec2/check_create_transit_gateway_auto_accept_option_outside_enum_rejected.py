"""create-transit-gateway-auto-accept-option-outside-enum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-transit-gateway-auto-accept-option-outside-enum-rejected"
GROUP = "transit-gateway-options"
SERVICES = ["ec2"]

_OUTSIDE_ENUM = "enabled"


def _gateways_named(ec2, name: str) -> list[dict]:
    """Every transit gateway carrying Name ``name`` that is not already deleted."""
    found = []
    pages = ec2.get_paginator("describe_transit_gateways").paginate(
        Filters=[{"Name": "tag:Name", "Values": [name]}]
    )
    for page in pages:
        found.extend(g for g in page["TransitGateways"] if g["State"] != "deleted")
    return found


def _remove_gateway(ec2, gateway_id: str, budget_s: float) -> None:
    """Wait out pending, delete the gateway and poll until it reads deleted."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    deleted = False
    while True:
        try:
            gateways = ec2.describe_transit_gateways(TransitGatewayIds=[gateway_id])[
                "TransitGateways"
            ]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidTransitGatewayID.NotFound":
                return
            raise
        state = gateways[0]["State"] if gateways else "deleted"
        if state == "deleted":
            return
        if state == "available" and not deleted:
            ec2.delete_transit_gateway(TransitGatewayId=gateway_id)
            deleted = True
        if time.monotonic() > deadline:
            raise AssertionError(f"transit gateway still {state!r} after {budget_s}s of cleanup")
        time.sleep(delay)
        delay = min(delay * 2, 15.0)


def _cleanup_budget(ctx) -> float:
    """Seconds a gateway removal may poll, capped by what the run has left."""
    left = ctx.time_left()
    return 900.0 if left is None else max(5.0, min(900.0, left - 10.0))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTransitGateway creates a gateway with AutoAcceptSharedAttachments enable, and refuses a
    value outside disable and enable with InvalidParameterValue and creates no gateway.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-tgw-")
    tag_spec = [
        {
            "ResourceType": "transit-gateway",
            "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}],
        }
    ]
    control_name = ctx.unique_name("sim2real-behav-tgw-ok-")
    control_tags = [
        {
            "ResourceType": "transit-gateway",
            "Tags": [{"Key": "Name", "Value": control_name}, {"Key": "sim2real", "Value": CHECK}],
        }
    ]

    control = ec2.create_transit_gateway(
        Description=control_name,
        Options={"AutoAcceptSharedAttachments": "enable"},
        TagSpecifications=control_tags,
    )["TransitGateway"]
    control_id = control["TransitGatewayId"]
    ctx.on_cleanup(lambda: _remove_gateway(ec2, control_id, _cleanup_budget(ctx)))
    read = ec2.describe_transit_gateways(TransitGatewayIds=[control_id])["TransitGateways"]
    assert len(read) == 1, f"the created gateway read back {len(read)} times: {read!r}"
    accepted = read[0]["Options"]["AutoAcceptSharedAttachments"]
    assert accepted == "enable", (
        f"a gateway created with AutoAcceptSharedAttachments 'enable' reads back {accepted!r}"
    )

    try:
        created = ec2.create_transit_gateway(
            Description=name,
            Options={"AutoAcceptSharedAttachments": _OUTSIDE_ENUM},
            TagSpecifications=tag_spec,
        )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"]["Message"]
    else:
        gateway_id = created["TransitGateway"]["TransitGatewayId"]
        ctx.on_cleanup(lambda gid=gateway_id: _remove_gateway(ec2, gid, _cleanup_budget(ctx)))
        raise AssertionError(
            "CreateTransitGateway accepted AutoAcceptSharedAttachments 'enabled', outside "
            f"disable and enable, and created a gateway: {created['TransitGateway']!r}"
        )
    assert code == "InvalidParameterValue", (
        f"AutoAcceptSharedAttachments 'enabled' was refused with {code!r} ({message!r}), "
        "expected InvalidParameterValue"
    )
    # AWS ends this message with a space after the period.
    expected = f"Value ({_OUTSIDE_ENUM}) for parameter AutoAcceptSharedAttachments is invalid. "
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    leftover = _gateways_named(ec2, name)
    assert leftover == [], (
        f"the refused create left {len(leftover)} transit gateway(s) named after it: "
        f"{[g['State'] for g in leftover]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
