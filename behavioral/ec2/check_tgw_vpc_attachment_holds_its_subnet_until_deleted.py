"""tgw-vpc-attachment-holds-its-subnet-until-deleted."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tgw-vpc-attachment-holds-its-subnet-until-deleted"
GROUP = "transit-gateway"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped(value, pattern: str, what: str) -> None:
    """Raise unless ``value`` matches the documented id ``pattern`` in full."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} has an unexpected form: {value!r}"
    )


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _wait_for(read, done, *, budget_s: float, what: str):
    """Call ``read()`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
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


def _tgw_state(ec2, tgw_id: str) -> str:
    return ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"][0]["State"]


def _attachment_state(ec2, attachment_id: str) -> str:
    found = ec2.describe_transit_gateway_vpc_attachments(TransitGatewayAttachmentIds=[attachment_id])
    return found["TransitGatewayVpcAttachments"][0]["State"]


def _delete_tgw(ec2, tgw_id: str) -> None:
    """Delete the gateway unless a read already shows it deleted, then wait for deleted."""
    if _tgw_state(ec2, tgw_id) == "deleted":
        return
    ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    _wait_for(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "deleted",
              budget_s=900, what="transit gateway deleted")


def _delete_attachment(ec2, attachment_id: str) -> None:
    """Delete the attachment unless a read already shows it deleted, then wait for deleted."""
    if _attachment_state(ec2, attachment_id) == "deleted":
        return
    ec2.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=attachment_id)
    _wait_for(lambda: _attachment_state(ec2, attachment_id), lambda s: s == "deleted",
              budget_s=900, what="attachment deleted")


def _subnet_ids(ec2, vpc_id: str) -> list:
    pages = ec2.get_paginator("describe_subnets").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])
    return sorted(s["SubnetId"] for page in pages for s in page["Subnets"])


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A transit gateway VPC attachment holds its subnet: DeleteSubnet is refused DependencyViolation
    until DeleteTransitGatewayVpcAttachment, which answers deleting, settles the attachment deleted.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/tgw-getting-started-cli.html
    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/tgw-vpc-attachments.html
    """
    ec2 = ctx.client("ec2")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.83.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, r"vpc-[0-9a-f]{8,17}", "CreateVpc's VpcId")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the region lists no available availability zone"
    held = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.83.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=held), "InvalidSubnetID.NotFound"))
    _shaped(held, r"subnet-[0-9a-f]{8,17}", "CreateSubnet's SubnetId")
    spare = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.83.2.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=spare), "InvalidSubnetID.NotFound"))
    _shaped(spare, r"subnet-[0-9a-f]{8,17}", "CreateSubnet's SubnetId")
    assert spare != held, "two CreateSubnet calls answered the same SubnetId"

    tgw_id = ec2.create_transit_gateway(
        Description="sim2real attachment subnet hold",
        TagSpecifications=[{"ResourceType": "transit-gateway", "Tags": tag}],
    )["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(lambda: _delete_tgw(ec2, tgw_id))
    _shaped(tgw_id, r"tgw-[0-9a-f]{8,17}", "CreateTransitGateway's TransitGatewayId")
    state = _wait_for(lambda: _tgw_state(ec2, tgw_id), lambda s: s in ("available", "deleted"),
                      budget_s=900, what="transit gateway available")
    assert state == "available", f"the transit gateway settled {state!r}"

    attachment_id = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw_id, VpcId=vpc_id, SubnetIds=[held],
        TagSpecifications=[{"ResourceType": "transit-gateway-attachment", "Tags": tag}],
    )["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]
    ctx.on_cleanup(lambda: _delete_attachment(ec2, attachment_id))
    _shaped(attachment_id, r"tgw-attach-[0-9a-f]{8,17}",
            "CreateTransitGatewayVpcAttachment's TransitGatewayAttachmentId")
    state = _wait_for(lambda: _attachment_state(ec2, attachment_id),
                      lambda s: s in ("available", "failed"),
                      budget_s=900, what="attachment available")
    assert state == "available", f"the attachment settled {state!r}"

    ec2.delete_subnet(SubnetId=spare)
    remaining = _wait_for(lambda: _subnet_ids(ec2, vpc_id), lambda ids: spare not in ids,
                          budget_s=60, what="the unattached subnet gone")
    assert remaining == [held], f"after deleting the unattached subnet the VPC holds {remaining!r}"

    got = _refusal(lambda: ec2.delete_subnet(SubnetId=held))
    want = ("DependencyViolation", f"The subnet '{held}' has dependencies and cannot be deleted.")
    assert got == want, f"deleting the attached subnet answered {got!r}, want {want!r}"
    assert _subnet_ids(ec2, vpc_id) == [held], "the refused DeleteSubnet removed the subnet anyway"

    deleting = ec2.delete_transit_gateway_vpc_attachment(
        TransitGatewayAttachmentId=attachment_id)["TransitGatewayVpcAttachment"]
    assert deleting["TransitGatewayAttachmentId"] == attachment_id, (
        "DeleteTransitGatewayVpcAttachment answered for a different attachment"
    )
    assert deleting["State"] in ("deleting", "deleted"), (
        f"DeleteTransitGatewayVpcAttachment answered state {deleting['State']!r}"
    )
    state = _wait_for(lambda: _attachment_state(ec2, attachment_id),
                      lambda s: s in ("deleted", "failed"),
                      budget_s=900, what="attachment deleted")
    assert state == "deleted", f"the deleted attachment settled {state!r}"

    pause = 2.0
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=held)
            break
        except ClientError as exc:
            # The attachment's network interface can outlive the deleted state briefly.
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 20.0)
    remaining = _wait_for(lambda: _subnet_ids(ec2, vpc_id), lambda ids: ids == [],
                          budget_s=60, what="the released subnet gone")
    assert remaining == [], f"after the attachment was deleted the VPC still holds {remaining!r}"

    _delete_tgw(ec2, tgw_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
