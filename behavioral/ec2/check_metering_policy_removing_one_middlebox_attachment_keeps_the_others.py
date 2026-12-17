"""metering-policy-removing-one-middlebox-attachment-keeps-the-others."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metering-policy-removing-one-middlebox-attachment-keeps-the-others"
GROUP = "transit-gateway-metering"
SERVICES = ["ec2"]

_BUSY = ("IncorrectState", "DependencyViolation")


def _patient(undo, *gone, attempts=10):
    """Cleanup retrying ``undo`` with backoff while a dependent is still going away."""

    def call():
        pause = 2.0
        for attempt in range(attempts):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in gone:
                    return
                if code not in _BUSY or attempt == attempts - 1:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return call


def _until(read, done, what, budget_s):
    """Poll ``read`` every 2 s until ``done`` holds; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {seen!r}")
        time.sleep(2)


def _attachment_state(ec2, attachment_id):
    found = ec2.describe_transit_gateway_vpc_attachments(TransitGatewayAttachmentIds=[attachment_id])[
        "TransitGatewayVpcAttachments"
    ]
    return found[0]["State"] if found else "deleted"


def _policy(ec2, policy_id):
    found = ec2.describe_transit_gateway_metering_policies(TransitGatewayMeteringPolicyIds=[policy_id])[
        "TransitGatewayMeteringPolicies"
    ]
    return found[0] if found else {"State": "deleted"}


def _delete_policy(ec2, policy_id):
    try:
        ec2.delete_transit_gateway_metering_policy(TransitGatewayMeteringPolicyId=policy_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidTransitGatewayMeteringPolicyId.NotFound":
            raise

    def state():
        try:
            return _policy(ec2, policy_id)["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidTransitGatewayMeteringPolicyId.NotFound":
                raise
            return "deleted"

    _until(state, lambda s: s == "deleted", "metering policy deleted", 300)


def _delete_attachment(ec2, attachment_id):
    try:
        ec2.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=attachment_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidTransitGatewayAttachmentID.NotFound":
            raise


def _delete_gateway(ec2, gateway_id, attachment_ids):
    """Wait for both attachments to finish deleting, then delete the gateway they held."""
    for attachment_id in attachment_ids:
        _until(lambda a=attachment_id: _attachment_state(ec2, a), lambda s: s == "deleted", "attachment deleted", 600)
    _patient(lambda: ec2.delete_transit_gateway(TransitGatewayId=gateway_id), "InvalidTransitGatewayID.NotFound")()


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Removing one of two middlebox attachments from a transit gateway metering policy leaves the other
    one listed, and adding the removed one back keeps the remaining one too.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/edit-middlebox-attachment.html
    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/create-middlebox-attachment.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-tgw-meter-")
    zone = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )[0]

    def tagged(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]

    subnets = []
    for octet in (81, 82):
        vpc_id = ec2.create_vpc(CidrBlock=f"10.{octet}.0.0/16", TagSpecifications=tagged("vpc"))["Vpc"]["VpcId"]
        ctx.on_cleanup(_patient(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.{octet}.1.0/28", AvailabilityZone=zone, TagSpecifications=tagged("subnet")
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_patient(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        subnets.append((vpc_id, subnet_id))

    gateway_id = ec2.create_transit_gateway(Description=name, TagSpecifications=tagged("transit-gateway"))[
        "TransitGateway"
    ]["TransitGatewayId"]
    attachment_ids: list = []
    ctx.on_cleanup(lambda: _delete_gateway(ec2, gateway_id, list(attachment_ids)))
    assert re.fullmatch(r"tgw-[0-9a-f]{17}", gateway_id), f"unexpected transit gateway id shape: {gateway_id!r}"
    _until(
        lambda: ec2.describe_transit_gateways(TransitGatewayIds=[gateway_id])["TransitGateways"][0]["State"],
        lambda s: s == "available",
        "transit gateway available",
        600,
    )

    for vpc_id, subnet_id in subnets:
        attachment_id = ec2.create_transit_gateway_vpc_attachment(
            TransitGatewayId=gateway_id,
            VpcId=vpc_id,
            SubnetIds=[subnet_id],
            TagSpecifications=tagged("transit-gateway-attachment"),
        )["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]
        attachment_ids.append(attachment_id)
        ctx.on_cleanup(lambda a=attachment_id: _delete_attachment(ec2, a))
        assert re.fullmatch(r"tgw-attach-[0-9a-f]{17}", attachment_id), f"unexpected attachment id: {attachment_id!r}"
    for attachment_id in attachment_ids:
        _until(
            lambda a=attachment_id: _attachment_state(ec2, a), lambda s: s == "available", "attachment available", 600
        )
    first, second = attachment_ids

    policy_id = ec2.create_transit_gateway_metering_policy(
        TransitGatewayId=gateway_id,
        MiddleboxAttachmentIds=[first, second],
        TagSpecifications=tagged("transit-gateway-metering-policy"),
    )["TransitGatewayMeteringPolicy"]["TransitGatewayMeteringPolicyId"]
    ctx.on_cleanup(lambda: _delete_policy(ec2, policy_id))
    assert re.fullmatch(r"tgw-mp-[0-9a-f]{17}", policy_id), f"unexpected metering policy id: {policy_id!r}"
    both = _until(lambda: _policy(ec2, policy_id), lambda p: p["State"] == "available", "policy available", 300)
    assert set(both.get("MiddleboxAttachmentIds", [])) == {first, second}, (
        f"the new policy lists middlebox attachments {both.get('MiddleboxAttachmentIds')!r}, expected both"
    )

    ec2.modify_transit_gateway_metering_policy(TransitGatewayMeteringPolicyId=policy_id, RemoveMiddleboxAttachmentIds=[first])
    after_remove = _until(lambda: _policy(ec2, policy_id), lambda p: p["State"] == "available", "policy available", 300)
    assert after_remove.get("MiddleboxAttachmentIds", []) == [second], (
        f"after removing one attachment the policy lists {after_remove.get('MiddleboxAttachmentIds')!r}, "
        f"expected only the other"
    )

    ec2.modify_transit_gateway_metering_policy(TransitGatewayMeteringPolicyId=policy_id, AddMiddleboxAttachmentIds=[first])
    after_add = _until(lambda: _policy(ec2, policy_id), lambda p: p["State"] == "available", "policy available", 300)
    assert set(after_add.get("MiddleboxAttachmentIds", [])) == {first, second}, (
        f"after adding the attachment back the policy lists {after_add.get('MiddleboxAttachmentIds')!r}, "
        f"expected both"
    )
    assert after_add["TransitGatewayId"] == gateway_id, (
        f"the policy names transit gateway {after_add.get('TransitGatewayId')!r}, expected the one it was made on"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
