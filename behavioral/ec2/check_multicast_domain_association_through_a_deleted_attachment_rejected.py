"""multicast-domain-association-through-a-deleted-attachment-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multicast-domain-association-through-a-deleted-attachment-rejected"
GROUP = "transit-gateway-multicast"
SERVICES = ["ec2"]

_CIDR = "10.73.0.0/16"
_SUBNET_CIDR = "10.73.8.0/24"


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 240.0))


def _tgw_state(ec2, tgw_id: str) -> str:
    rows = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    return rows[0]["State"] if rows else "absent"


def _domain_state(ec2, domain_id: str) -> str:
    try:
        rows = ec2.describe_transit_gateway_multicast_domains(
            TransitGatewayMulticastDomainIds=[domain_id]
        )["TransitGatewayMulticastDomains"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidTransitGatewayMulticastDomainId.NotFound":
            return "absent"
        raise
    return rows[0]["State"] if rows else "absent"


def _attachment_state(ec2, attachment_id: str) -> str:
    try:
        rows = ec2.describe_transit_gateway_vpc_attachments(
            TransitGatewayAttachmentIds=[attachment_id]
        )["TransitGatewayVpcAttachments"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidTransitGatewayAttachmentID.NotFound":
            return "absent"
        raise
    return rows[0]["State"] if rows else "absent"


def _subnet_rows(ec2, domain_id: str, attachment_id: str) -> list:
    """The domain's association rows for ``attachment_id`` that are not disassociated."""
    rows = []
    for page in ec2.get_paginator("get_transit_gateway_multicast_domain_associations").paginate(
        TransitGatewayMulticastDomainId=domain_id
    ):
        for row in page["MulticastDomainAssociations"]:
            if row["TransitGatewayAttachmentId"] == attachment_id and row["Subnet"]["State"] != "disassociated":
                rows.append(row)
    return rows


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A multicast domain associates a subnet only through an available attachment: the same
    subnet and attachment that associated while available are refused once it is deleted.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AssociateTransitGatewayMulticastDomain.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-mcast-")

    def spec(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}]

    vpc_id = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"VPC id {vpc_id!r} lacks the vpc- prefix"

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reports no available Availability Zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0], TagSpecifications=spec("subnet")
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert subnet_id.startswith("subnet-"), f"subnet id {subnet_id!r} lacks the subnet- prefix"

    tgw_id = ec2.create_transit_gateway(
        Description=label,
        Options={
            "MulticastSupport": "enable",
            "DefaultRouteTableAssociation": "disable",
            "DefaultRouteTablePropagation": "disable",
        },
        TagSpecifications=spec("transit-gateway"),
    )["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_transit_gateway(TransitGatewayId=tgw_id), "InvalidTransitGatewayID.NotFound")
    )
    assert tgw_id.startswith("tgw-"), f"transit gateway id {tgw_id!r} lacks the tgw- prefix"
    _wait(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "available", "transit gateway available", _budget(ctx, 600))

    domain_id = ec2.create_transit_gateway_multicast_domain(
        TransitGatewayId=tgw_id, TagSpecifications=spec("transit-gateway-multicast-domain")
    )["TransitGatewayMulticastDomain"]["TransitGatewayMulticastDomainId"]

    def drop_domain() -> None:
        _teardown(
            lambda: ec2.delete_transit_gateway_multicast_domain(TransitGatewayMulticastDomainId=domain_id),
            "InvalidTransitGatewayMulticastDomainId.NotFound",
        )()
        _wait(lambda: _domain_state(ec2, domain_id), lambda s: s in ("deleted", "absent"), "domain deleted", 300)

    ctx.on_cleanup(drop_domain)
    assert domain_id.startswith("tgw-mcast-domain-"), f"domain id {domain_id!r} lacks the tgw-mcast-domain- prefix"
    _wait(lambda: _domain_state(ec2, domain_id), lambda s: s == "available", "domain available", _budget(ctx, 300))

    attachment_id = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw_id, VpcId=vpc_id, SubnetIds=[subnet_id],
        TagSpecifications=spec("transit-gateway-attachment"),
    )["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]

    def drop_attachment() -> None:
        if _attachment_state(ec2, attachment_id) in ("deleted", "absent"):
            return
        _teardown(
            lambda: ec2.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=attachment_id),
            "InvalidTransitGatewayAttachmentID.NotFound",
        )()
        _wait(lambda: _attachment_state(ec2, attachment_id), lambda s: s in ("deleted", "absent"),
              "attachment deleted", 540)

    ctx.on_cleanup(drop_attachment)
    assert attachment_id.startswith("tgw-attach-"), f"attachment id {attachment_id!r} lacks the tgw-attach- prefix"
    _wait(lambda: _attachment_state(ec2, attachment_id), lambda s: s == "available",
          "attachment available", _budget(ctx, 600))

    # Positive control: the available attachment associates the subnet.
    ec2.associate_transit_gateway_multicast_domain(
        TransitGatewayMulticastDomainId=domain_id, TransitGatewayAttachmentId=attachment_id, SubnetIds=[subnet_id]
    )
    rows = _wait(lambda: _subnet_rows(ec2, domain_id, attachment_id),
                 lambda r: bool(r) and all(x["Subnet"]["State"] == "associated" for x in r),
                 "subnet associated", _budget(ctx, 300))
    assert [x["Subnet"]["SubnetId"] for x in rows] == [subnet_id], (
        f"the domain lists subnets {[x['Subnet']['SubnetId'] for x in rows]!r} for the attachment, expected only its own"
    )

    ec2.disassociate_transit_gateway_multicast_domain(
        TransitGatewayMulticastDomainId=domain_id, TransitGatewayAttachmentId=attachment_id, SubnetIds=[subnet_id]
    )
    _wait(lambda: _subnet_rows(ec2, domain_id, attachment_id), lambda r: r == [],
          "subnet disassociated", _budget(ctx, 300))

    ec2.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=attachment_id)
    final = _wait(lambda: _attachment_state(ec2, attachment_id), lambda s: s in ("deleted", "absent"),
                  "attachment deleted", _budget(ctx, 540))
    assert final == "deleted", f"a deleted attachment should still describe as 'deleted', read {final!r}"

    code, message = _refusal(
        lambda: ec2.associate_transit_gateway_multicast_domain(
            TransitGatewayMulticastDomainId=domain_id, TransitGatewayAttachmentId=attachment_id,
            SubnetIds=[subnet_id],
        )
    )
    expected = ("IncorrectState", f"{attachment_id} is in invalid state")
    assert (code, message) == expected, (
        f"association through the deleted attachment gave {code!r}: {message!r}, expected {expected!r}"
    )

    after = _subnet_rows(ec2, domain_id, attachment_id)
    assert after == [], f"the refused association still left rows for the attachment: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
