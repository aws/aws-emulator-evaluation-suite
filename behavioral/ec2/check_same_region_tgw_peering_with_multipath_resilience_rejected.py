"""same-region-tgw-peering-with-multipath-resilience-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "same-region-tgw-peering-with-multipath-resilience-rejected"
GROUP = "transit-gateway-peering"
SERVICES = ["ec2"]

_ENDED = ("deleted", "failed", "rejected")


def _tagged(kind, marker):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": marker}]}]


def _poll(read, done, what, budget_s=600.0):
    """Poll ``read()`` until ``done`` holds for its value; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last value {value!r}")
        time.sleep(2)


def _gateway_state(ec2, tgw_id):
    found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    return found[0]["State"] if found else "deleted"


def _drop_gateway(ec2, tgw_id):
    """Delete a gateway, backing off while its peering is still going away, then wait for it."""
    delay = 2.0
    for attempt in range(10):
        try:
            ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidTransitGatewayID.NotFound":
                return
            if code != "IncorrectState" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    _poll(lambda: _gateway_state(ec2, tgw_id), lambda s: s == "deleted", f"{tgw_id} deleted")


def _peering(ec2, attachment_id):
    found = ec2.describe_transit_gateway_peering_attachments(
        TransitGatewayAttachmentIds=[attachment_id])["TransitGatewayPeeringAttachments"]
    return found[0] if found else {"State": "deleted"}


def _drop_peering(ec2, attachment_id):
    try:
        ec2.delete_transit_gateway_peering_attachment(TransitGatewayAttachmentId=attachment_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidTransitGatewayAttachmentID.NotFound":
            raise
    _poll(lambda: _peering(ec2, attachment_id)["State"], lambda s: s in _ENDED,
          f"{attachment_id} deleted")


def _own_peerings(ec2, tgw_id):
    """Every peering attachment requested from ``tgw_id`` that has not ended."""
    pages = ec2.get_paginator("describe_transit_gateway_peering_attachments").paginate(
        Filters=[{"Name": "transit-gateway-id", "Values": [tgw_id]}])
    return [a["TransitGatewayAttachmentId"] for page in pages
            for a in page["TransitGatewayPeeringAttachments"] if a["State"] not in _ENDED]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Multipath resilience is cross-Region only: a same-Region peering asking for it is refused and
    creates nothing; the same peering declining it is created and reports no multipath status.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/enable-multipath-resilience-tgw.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-tgwmp-")

    gateways = []
    for side in ("requester", "accepter"):
        tgw_id = ec2.create_transit_gateway(
            Description=f"sim2real multipath {side}",
            TagSpecifications=_tagged("transit-gateway", marker),
        )["TransitGateway"]["TransitGatewayId"]
        ctx.on_cleanup(lambda t=tgw_id: _drop_gateway(ec2, t))
        assert re.fullmatch(r"tgw-[0-9a-f]{8,17}", tgw_id), (
            f"CreateTransitGateway returned id {tgw_id!r}"
        )
        gateways.append(tgw_id)
    for tgw_id in gateways:
        _poll(lambda t=tgw_id: _gateway_state(ec2, t), lambda s: s == "available",
              f"{tgw_id} available")
    requester, accepter = gateways

    def _request(**options):
        return ec2.create_transit_gateway_peering_attachment(
            TransitGatewayId=requester, PeerTransitGatewayId=accepter,
            PeerAccountId=ctx.account, PeerRegion=ctx.region,
            TagSpecifications=_tagged("transit-gateway-attachment", marker), **options,
        )["TransitGatewayPeeringAttachment"]

    try:
        accepted = _request(Options={"AllowMultipathResilience": True})
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        wrong_id = accepted["TransitGatewayAttachmentId"]
        ctx.on_cleanup(lambda: _drop_peering(ec2, wrong_id))
        raise AssertionError(f"a same-Region peering with multipath resilience was created: "
                             f"{accepted!r}")
    assert refused == (
        "InvalidParameterValue",
        "MultipathResilience is only supported on cross-region peering attachments.",
    ), f"a same-Region peering asking for multipath resilience was refused with {refused!r}"
    left = _own_peerings(ec2, requester)
    assert left == [], f"the refused request left peering attachments {left!r}"

    plain = _request(Options={"AllowMultipathResilience": False})
    attachment_id = plain["TransitGatewayAttachmentId"]
    ctx.on_cleanup(lambda: _drop_peering(ec2, attachment_id))
    assert re.fullmatch(r"tgw-attach-[0-9a-f]{8,17}", attachment_id), (
        f"CreateTransitGatewayPeeringAttachment returned id {attachment_id!r}"
    )
    settled = _poll(lambda: _peering(ec2, attachment_id),
                    lambda a: a["State"] == "pendingAcceptance", f"{attachment_id} pendingAcceptance")
    options = settled.get("Options", {})
    assert "MultipathResilienceStatus" not in options, (
        f"a same-Region peering declining multipath resilience reports options {options!r}"
    )
    listed = _poll(lambda: _own_peerings(ec2, requester), lambda ids: attachment_id in ids,
                   f"{attachment_id} listed for its requester", budget_s=120.0)
    assert listed == [attachment_id], f"the requester lists {listed!r}, not only {attachment_id!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
