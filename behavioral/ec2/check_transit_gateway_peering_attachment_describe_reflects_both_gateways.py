"""transit-gateway-peering-attachment-describe-reflects-both-gateways."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-peering-attachment-describe-reflects-both-gateways"
GROUP = "relation"
SERVICES = ["ec2"]


def _tagged(kind, label):
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}]


def _poll(read, ok, what, budget_s=600.0):
    """Re-read every 2 s until ``ok`` holds; on timeout raise with the last answer."""
    end = time.monotonic() + budget_s
    while True:
        answer = read()
        if ok(answer):
            return answer
        if time.monotonic() > end:
            raise AssertionError(f"{what}: still {answer!r} after {budget_s}s")
        time.sleep(2)


def _gateway_state(ec2, tgw_id):
    rows = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    return rows[0]["State"] if rows else "deleted"


def _peering(ec2, att_id):
    try:
        rows = ec2.describe_transit_gateway_peering_attachments(TransitGatewayAttachmentIds=[att_id])[
            "TransitGatewayPeeringAttachments"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidTransitGatewayAttachmentID.NotFound":
            return None
        raise
    return rows[0] if rows else None


def _new_gateway(ctx, ec2, label, asn):
    tgw_id = ec2.create_transit_gateway(
        Description=label,
        Options={"AmazonSideAsn": asn},
        TagSpecifications=_tagged("transit-gateway", label),
    )["TransitGateway"]["TransitGatewayId"]

    def remove():
        try:
            ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidTransitGatewayID.NotFound":
                raise
        _poll(lambda: _gateway_state(ec2, tgw_id), lambda s: s == "deleted", f"gateway {tgw_id} deleted")

    ctx.on_cleanup(remove)
    assert re.fullmatch(r"tgw-[0-9a-f]{8,17}", tgw_id), f"CreateTransitGateway returned id {tgw_id!r}, not a tgw- id"
    return tgw_id


def _remove_peering(ec2, att_id):
    try:
        ec2.delete_transit_gateway_peering_attachment(TransitGatewayAttachmentId=att_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidTransitGatewayAttachmentID.NotFound":
            raise
    _poll(
        lambda: (_peering(ec2, att_id) or {"State": "deleted"})["State"],
        lambda s: s == "deleted",
        f"peering {att_id} deleted",
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After CreateTransitGatewayPeeringAttachment between two gateways of one account and Region,
    the describe calls return the requester and accepter gateway, owner and Region it was given; a
    transit-gateway-id filter on the accepter lists the accepter's own attachment for the peering.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/tgw-peering.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-tgwpeer-")
    requester = _new_gateway(ctx, ec2, label + "-req", 64701)
    accepter = _new_gateway(ctx, ec2, label + "-acc", 64702)
    for tgw_id in (requester, accepter):
        _poll(lambda t=tgw_id: _gateway_state(ec2, t), lambda s: s == "available", f"gateway {tgw_id} available")

    created = ec2.create_transit_gateway_peering_attachment(
        TransitGatewayId=requester,
        PeerTransitGatewayId=accepter,
        PeerAccountId=ctx.account,
        PeerRegion=ctx.region,
        TagSpecifications=_tagged("transit-gateway-attachment", label),
    )["TransitGatewayPeeringAttachment"]
    att_id = created["TransitGatewayAttachmentId"]
    ctx.on_cleanup(lambda: _remove_peering(ec2, att_id))
    assert re.fullmatch(r"tgw-attach-[0-9a-f]{8,17}", att_id), f"the peering create returned id {att_id!r}, not a tgw-attach- id"

    # pendingAcceptance is where an unaccepted request rests; nothing here accepts it.
    seen = _poll(
        lambda: _peering(ec2, att_id),
        lambda a: a is not None and a["State"] == "pendingAcceptance",
        "peering awaiting acceptance",
    )
    sides = {
        "RequesterTgwInfo": (requester, seen["RequesterTgwInfo"]),
        "AccepterTgwInfo": (accepter, seen["AccepterTgwInfo"]),
    }
    for side, (tgw_id, info) in sides.items():
        assert info["TransitGatewayId"] == tgw_id, f"{side} gateway {info['TransitGatewayId']!r} != {tgw_id!r}"
        assert info["OwnerId"] == ctx.account, f"{side} owner is not this account: {len(info['OwnerId'])}-char id"
        assert info["Region"] == ctx.region, f"{side} Region {info['Region']!r} != {ctx.region!r}"
    tag_map = {t["Key"]: t["Value"] for t in seen["Tags"]}
    assert tag_map == {"Name": label, "sim2real": CHECK}, f"peering tags {tag_map!r}"

    def by_gateway(tgw_id):
        rows = ec2.describe_transit_gateway_peering_attachments(
            Filters=[{"Name": "transit-gateway-id", "Values": [tgw_id]}]
        )["TransitGatewayPeeringAttachments"]
        return [a["TransitGatewayAttachmentId"] for a in rows]

    listed = by_gateway(requester)
    assert listed == [att_id], f"filtering on the requester gateway listed {listed!r}"
    # The accepter gateway holds its own attachment for the same peering, under another id.
    listed = by_gateway(accepter)
    assert len(listed) == 1 and listed[0] != att_id, f"filtering on the accepter gateway listed {listed!r}"
    mirror_id = listed[0]
    assert re.fullmatch(r"tgw-attach-[0-9a-f]{8,17}", mirror_id), f"accepter-side attachment id {mirror_id!r}"
    mirror = _peering(ec2, mirror_id)
    assert mirror is not None, "the accepter-side attachment the filter listed is not found by id"
    pair = (mirror["RequesterTgwInfo"]["TransitGatewayId"], mirror["AccepterTgwInfo"]["TransitGatewayId"])
    assert pair == (requester, accepter), f"accepter-side requester/accepter gateways {pair!r}"
    assert (mirror["State"], mirror["Tags"]) == ("pendingAcceptance", []), (
        f"accepter-side state/tags {(mirror['State'], mirror['Tags'])!r}"
    )
    # A gateway id never created here matches no peering, so the filter is applied, not ignored.
    listed = by_gateway("tgw-" + uuid.uuid4().hex[:17])
    assert listed == [], f"filtering on a gateway id that does not exist listed {listed!r}"

    generic = ec2.describe_transit_gateway_attachments(TransitGatewayAttachmentIds=[att_id])["TransitGatewayAttachments"]
    assert len(generic) == 1, f"DescribeTransitGatewayAttachments returned {len(generic)} rows for the peering"
    row = generic[0]
    assert (row["ResourceType"], row["TransitGatewayId"], row["ResourceId"]) == ("peering", requester, accepter), (
        f"generic attachment row type/gateway/resource {(row['ResourceType'], row['TransitGatewayId'], row['ResourceId'])!r}"
    )
    assert row["State"] == "pendingAcceptance", f"generic attachment state {row['State']!r}"
    mirrored = ec2.describe_transit_gateway_attachments(TransitGatewayAttachmentIds=[mirror_id])["TransitGatewayAttachments"]
    got = [(r["ResourceType"], r["TransitGatewayId"], r["ResourceId"]) for r in mirrored]
    assert got == [("peering", accepter, requester)], f"accepter-side generic row type/gateway/resource {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
