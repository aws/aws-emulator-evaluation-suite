"""delete-transit-gateway-with-vpc-attachment-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-transit-gateway-with-vpc-attachment-rejected"
GROUP = "transit-gateway-lifecycle"
SERVICES = ["ec2"]


def _spec(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; a failure other than the resource's not-found code raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, ok, label: str, budget_s: float):
    """Poll ``read()`` until ``ok(value)``; raise with the last value once ``budget_s`` passes."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last {value!r}")
        time.sleep(delay)
        delay = min(2.0, delay * 1.5)


def _refused(fn) -> tuple[str, str]:
    """The (code, message) of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {out!r}")


def _tgw_state(ec2, tgw_id: str) -> str:
    try:
        found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidTransitGatewayID.NotFound":
            return "gone"
        raise
    return found[0]["State"] if found else "gone"


def _attachment_state(ec2, attachment_id: str) -> str:
    try:
        found = ec2.describe_transit_gateway_vpc_attachments(
            TransitGatewayAttachmentIds=[attachment_id])["TransitGatewayVpcAttachments"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidTransitGatewayAttachmentID.NotFound":
            return "gone"
        raise
    return found[0]["State"] if found else "gone"


def _remove_tgw(ec2, tgw_id: str) -> None:
    """Delete the transit gateway unless it already reads deleted, then wait until it is."""
    if _tgw_state(ec2, tgw_id) not in ("deleted", "gone"):
        ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    _until(lambda: _tgw_state(ec2, tgw_id), lambda s: s in ("deleted", "gone"), "transit gateway deleted", 500.0)


def _remove_attachment(ec2, attachment_id: str) -> None:
    """Delete the VPC attachment unless it already reads deleted, then wait until it is."""
    _until(lambda: _attachment_state(ec2, attachment_id), lambda s: s not in ("pending", "modifying"),
           "attachment settled", 300.0)
    if _attachment_state(ec2, attachment_id) not in ("deleted", "gone", "deleting"):
        ec2.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=attachment_id)
    _until(lambda: _attachment_state(ec2, attachment_id), lambda s: s in ("deleted", "gone"),
           "attachment deleted", 400.0)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteTransitGateway is refused while a VPC attachment exists and the gateway stays available;
    once the attachment is deleted the same call moves the gateway to deleting and then deleted.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/delete-tgw.html
    """
    ec2 = ctx.client("ec2")

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, f"no available Availability Zone in {ctx.region!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.71.0.0/16",
                            TagSpecifications=_spec("vpc", ctx.unique_name("sim2real-tgwdel-vpc")))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"VPC id has an unexpected form: {vpc_id!r}"

    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.71.1.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=_spec("subnet", ctx.unique_name("sim2real-tgwdel-sub")))[
        "Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
    assert subnet_id.startswith("subnet-"), f"subnet id has an unexpected form: {subnet_id!r}"

    tgw_id = ec2.create_transit_gateway(
        Description="sim2real delete-with-attachment",
        TagSpecifications=_spec("transit-gateway", ctx.unique_name("sim2real-tgwdel")),
    )["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(lambda t=tgw_id: _remove_tgw(ec2, t))
    assert tgw_id.startswith("tgw-"), f"transit gateway id has an unexpected form: {tgw_id!r}"
    _until(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "available", "transit gateway available", 600.0)

    attachment_id = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw_id, VpcId=vpc_id, SubnetIds=[subnet_id],
        TagSpecifications=_spec("transit-gateway-attachment", ctx.unique_name("sim2real-tgwdel-att")),
    )["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]
    ctx.on_cleanup(lambda a=attachment_id: _remove_attachment(ec2, a))
    assert attachment_id.startswith("tgw-attach-"), f"attachment id has an unexpected form: {attachment_id!r}"
    _until(lambda: _attachment_state(ec2, attachment_id), lambda s: s == "available", "attachment available", 600.0)

    code, message = _refused(lambda: ec2.delete_transit_gateway(TransitGatewayId=tgw_id))
    assert (code, message) == (
        "IncorrectState",
        f"{tgw_id} has non-deleted VPC Attachments: {attachment_id}.",
    ), f"unexpected refusal for a gateway with an attachment: {(code, message)!r}"

    state_after_refusal = _tgw_state(ec2, tgw_id)
    assert state_after_refusal == "available", (
        f"a refused delete must leave the gateway available, read {state_after_refusal!r}"
    )
    attachment_after_refusal = _attachment_state(ec2, attachment_id)
    assert attachment_after_refusal == "available", (
        f"a refused delete must leave the attachment available, read {attachment_after_refusal!r}"
    )

    _remove_attachment(ec2, attachment_id)

    deleting = ec2.delete_transit_gateway(TransitGatewayId=tgw_id)["TransitGateway"]
    assert deleting["TransitGatewayId"] == tgw_id, f"delete answered for another gateway: {deleting!r}"
    assert deleting["State"] in ("deleting", "deleted"), f"delete should start deletion, got {deleting['State']!r}"
    final = _until(lambda: _tgw_state(ec2, tgw_id), lambda s: s in ("deleted", "gone"),
                   "transit gateway deleted", 600.0)
    assert final in ("deleted", "gone"), f"the gateway should end deleted, read {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
