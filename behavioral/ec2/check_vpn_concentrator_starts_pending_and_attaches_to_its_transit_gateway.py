"""vpn-concentrator-starts-pending-and-attaches-to-its-transit-gateway."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpn-concentrator-starts-pending-and-attaches-to-its-transit-gateway"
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


def _deadline(ctx, wanted_s: float) -> float:
    left = ctx.time_left()
    cap = wanted_s if left is None else max(5.0, min(wanted_s, left - 120.0))
    return time.monotonic() + cap


def _poll(read, done, deadline: float, what: str):
    """Read until ``done(value)``; read first, then sleep at most 2 s between reads."""
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled; last read {value!r}")
        time.sleep(2)


def _gateway(ec2, tgw_id):
    found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    return found[0] if found else None


def _concentrator(ec2, vcn_id):
    found = ec2.describe_vpn_concentrators(VpnConcentratorIds=[vcn_id])["VpnConcentrators"]
    return found[0] if found else None


def _vcn_attachments(ec2, tgw_id):
    """Every vpn-concentrator attachment of the gateway, across all pages."""
    rows, token = [], None
    while True:
        kwargs = {"Filters": [{"Name": "transit-gateway-id", "Values": [tgw_id]},
                              {"Name": "resource-type", "Values": ["vpn-concentrator"]}]}
        if token:
            kwargs["NextToken"] = token
        page = ec2.describe_transit_gateway_attachments(**kwargs)
        rows.extend(page["TransitGatewayAttachments"])
        token = page.get("NextToken")
        if not token:
            return rows


def _drop_gateway(ec2, tgw_id, deadline_s: float):
    """Delete the gateway once its concentrator attachment has cleared, then wait until deleted."""
    end = time.monotonic() + deadline_s
    _poll(lambda: _vcn_attachments(ec2, tgw_id),
          lambda rows: all(a["State"] == "deleted" for a in rows), end,
          "the gateway's vpn-concentrator attachment")
    ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    _poll(lambda: _gateway(ec2, tgw_id),
          lambda g: g is None or g["State"] == "deleted", end, "the transit gateway delete")


def _drop_concentrator(ec2, vcn_id, deadline_s: float):
    end = time.monotonic() + deadline_s
    current = _concentrator(ec2, vcn_id)
    if current is None or current["State"] == "deleted":
        return
    ec2.delete_vpn_concentrator(VpnConcentratorId=vcn_id)
    _poll(lambda: _concentrator(ec2, vcn_id),
          lambda c: c is None or c["State"] == "deleted", end, "the concentrator delete")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateVpnConcentrator answers in the pending state, then the concentrator becomes available
    on the named transit gateway through a vpn-concentrator attachment, which clears on delete.

    Reference: https://docs.aws.amazon.com/vpn/latest/s2svpn/create-vpn-concentrator.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-vcn-")

    tgw = ec2.create_transit_gateway(
        Description=name,
        TagSpecifications=[{"ResourceType": "transit-gateway",
                            "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["TransitGateway"]
    tgw_id = tgw["TransitGatewayId"]
    ctx.on_cleanup(_teardown(lambda: _drop_gateway(ec2, tgw_id, 600.0),
                             "InvalidTransitGatewayID.NotFound"))
    assert tgw_id.startswith("tgw-"), f"transit gateway id {tgw_id!r}"
    _poll(lambda: _gateway(ec2, tgw_id), lambda g: g is not None and g["State"] == "available",
          _deadline(ctx, 600.0), "the transit gateway create")

    created = ec2.create_vpn_concentrator(
        Type="ipsec.1",
        TransitGatewayId=tgw_id,
        TagSpecifications=[{"ResourceType": "vpn-concentrator",
                            "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["VpnConcentrator"]
    vcn_id = created["VpnConcentratorId"]
    ctx.on_cleanup(_teardown(lambda: _drop_concentrator(ec2, vcn_id, 300.0),
                             "InvalidVpnConcentratorID.NotFound"))

    # The create's own answer reports the state the call starts the concentrator in.
    assert created["State"] == "pending", f"create answered state {created['State']!r}"
    assert created["TransitGatewayId"] == tgw_id, (
        f"create echoed gateway {created['TransitGatewayId']!r}, sent {tgw_id!r}"
    )
    assert vcn_id.startswith("vcn-"), f"concentrator id has shape {vcn_id[:4]!r}"

    ready = _poll(lambda: _concentrator(ec2, vcn_id),
                  lambda c: c is not None and c["State"] == "available",
                  _deadline(ctx, 900.0), "the concentrator create")
    attachment_id = ready.get("TransitGatewayAttachmentId", "")
    tags_read = {t["Key"]: t["Value"] for t in ready.get("Tags", [])}
    assert (ready["Type"], ready["TransitGatewayId"], tags_read.get("sim2real")) == (
        "ipsec.1", tgw_id, name), (
        f"available concentrator read {ready['Type']!r}, gateway match "
        f"{ready['TransitGatewayId'] == tgw_id}, tags {sorted(tags_read)!r}"
    )
    assert attachment_id.startswith("tgw-attach-"), (
        f"available concentrator carries attachment id of shape {attachment_id[:11]!r}"
    )

    seen = _poll(lambda: _vcn_attachments(ec2, tgw_id),
                 lambda rows: any(a["State"] == "available" for a in rows),
                 _deadline(ctx, 300.0), "the gateway's vpn-concentrator attachment")
    assert [(a["TransitGatewayAttachmentId"], a["ResourceType"], a["State"]) for a in seen] == [
        (attachment_id, "vpn-concentrator", "available")], (
        f"gateway lists {len(seen)} vpn-concentrator attachment(s): "
        f"{[(a['ResourceType'], a['State'], a['TransitGatewayAttachmentId'] == attachment_id) for a in seen]!r}"
    )

    _drop_concentrator(ec2, vcn_id, 300.0)
    gone = _poll(lambda: _vcn_attachments(ec2, tgw_id),
                 lambda rows: bool(rows) and all(a["State"] == "deleted" for a in rows),
                 _deadline(ctx, 300.0), "the attachment clearing after the concentrator delete")
    assert [a["TransitGatewayAttachmentId"] for a in gone] == [attachment_id], (
        f"after the delete the gateway lists {len(gone)} vpn-concentrator attachment(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
