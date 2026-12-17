"""tgw-metering-policy-modify-without-attachment-ids-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tgw-metering-policy-modify-without-attachment-ids-rejected"
GROUP = "transit-gateway-metering"
SERVICES = ["ec2"]


def _refused(fn):
    """(code, message) from the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the request to be refused, it was accepted: {answer!r}")


def _quiet_missing(undo, *codes):
    """Cleanup step tolerating only the resource's own not-found codes."""
    def step():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return step


def _await(read, ok, what, budget_s):
    """Poll ``read`` until ``ok`` holds of its value; raises naming ``what`` past ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _blocked_retry(undo):
    """Retry ``undo`` while a dependency being released still blocks it: 8 tries, backing off."""
    def step():
        for attempt in range(8):
            try:
                return undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                    raise
            time.sleep(min(2 ** attempt, 20))
    return step


def _gateway_state(ec2, tgw_id):
    rows = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    return rows[0]["State"] if rows else "deleted"


def _attachment_state(ec2, att_id):
    rows = ec2.describe_transit_gateway_vpc_attachments(TransitGatewayAttachmentIds=[att_id])[
        "TransitGatewayVpcAttachments"
    ]
    return rows[0]["State"] if rows else "deleted"


def _policy(ec2, policy_id):
    """The metering policy record, or None once it no longer lists."""
    try:
        rows = ec2.describe_transit_gateway_metering_policies(
            TransitGatewayMeteringPolicyIds=[policy_id]
        )["TransitGatewayMeteringPolicies"]
    except ClientError as exc:
        if "NotFound" in exc.response["Error"]["Code"]:
            return None
        raise
    return rows[0] if rows else None


def _remove_gateway(ec2, tgw_id, budget_s):
    ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    _await(lambda: _gateway_state(ec2, tgw_id), lambda s: s == "deleted",
           "transit gateway deletion", budget_s)


def _remove_attachment(ec2, att_id, budget_s):
    ec2.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=att_id)
    _await(lambda: _attachment_state(ec2, att_id), lambda s: s == "deleted",
           "VPC attachment deletion", budget_s)


def _remove_policy(ec2, policy_id, budget_s):
    _await(lambda: (_policy(ec2, policy_id) or {}).get("State", "deleted"),
           lambda s: s in ("available", "deleted"), "a settled metering policy", budget_s)
    if _policy(ec2, policy_id) is None:
        return
    ec2.delete_transit_gateway_metering_policy(TransitGatewayMeteringPolicyId=policy_id)
    _await(lambda: (_policy(ec2, policy_id) or {}).get("State", "deleted"),
           lambda s: s == "deleted", "metering policy deletion", budget_s)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyTransitGatewayMeteringPolicy naming no attachment to add or remove is refused and
    leaves the policy as it was; the same call adding a VPC attachment as middlebox is accepted.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/metering-policy-edit.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-tgwmp-")
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    wait_s = max(120.0, min(480.0, left / 4))

    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label},
                                                {"Key": "Name", "Value": label}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.51.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_quiet_missing(_blocked_retry(lambda v=vpc_id: ec2.delete_vpc(VpcId=v)),
                                  "InvalidVpcID.NotFound"))
    zone = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zone, "the region reports no available availability zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.51.1.0/28", AvailabilityZone=zone[0],
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_quiet_missing(_blocked_retry(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s)),
                                  "InvalidSubnetID.NotFound"))

    tgw_id = ec2.create_transit_gateway(
        Description=label, TagSpecifications=spec("transit-gateway")
    )["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(_quiet_missing(lambda t=tgw_id: _remove_gateway(ec2, t, wait_s),
                                  "InvalidTransitGatewayID.NotFound"))
    assert re.fullmatch(r"tgw-[0-9a-f]{17}", tgw_id), f"transit gateway id shape {tgw_id!r}"
    _await(lambda: _gateway_state(ec2, tgw_id), lambda s: s == "available",
           "the transit gateway becoming available", wait_s)

    att_id = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw_id, VpcId=vpc_id, SubnetIds=[subnet_id],
        TagSpecifications=spec("transit-gateway-attachment"),
    )["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]
    ctx.on_cleanup(_quiet_missing(lambda a=att_id: _remove_attachment(ec2, a, wait_s),
                                  "InvalidTransitGatewayAttachmentID.NotFound"))
    assert re.fullmatch(r"tgw-attach-[0-9a-f]{17}", att_id), f"attachment id shape {att_id!r}"
    _await(lambda: _attachment_state(ec2, att_id), lambda s: s == "available",
           "the VPC attachment becoming available", wait_s)

    policy_id = ec2.create_transit_gateway_metering_policy(
        TransitGatewayId=tgw_id, TagSpecifications=spec("transit-gateway-metering-policy")
    )["TransitGatewayMeteringPolicy"]["TransitGatewayMeteringPolicyId"]
    ctx.on_cleanup(lambda p=policy_id: _remove_policy(ec2, p, wait_s))
    assert re.fullmatch(r"tgw-mp-[0-9a-f]{17}", policy_id), f"metering policy id shape {policy_id!r}"
    _await(lambda: (_policy(ec2, policy_id) or {}).get("State"), lambda s: s == "available",
           "the metering policy becoming available", wait_s)

    code, msg = _refused(lambda: ec2.modify_transit_gateway_metering_policy(
        TransitGatewayMeteringPolicyId=policy_id
    ))
    want = (
        "Missing required parameter in request: Either AddMiddleboxAttachmentIds or "
        "RemoveMiddleboxAttachmentIds must be provided.."
    )
    assert (code, msg) == ("MissingParameter", want), (
        f"a modify naming no attachment answered {code!r}: {msg!r}"
    )
    unchanged = _policy(ec2, policy_id) or {}
    assert unchanged.get("MiddleboxAttachmentIds", []) == [], (
        f"the refused modify left {len(unchanged.get('MiddleboxAttachmentIds', []))} middleboxes"
    )
    assert unchanged.get("State") == "available", (
        f"the refused modify moved the policy to {unchanged.get('State')!r}"
    )

    added = ec2.modify_transit_gateway_metering_policy(
        TransitGatewayMeteringPolicyId=policy_id, AddMiddleboxAttachmentIds=[att_id]
    )["TransitGatewayMeteringPolicy"]
    assert added.get("TransitGatewayMeteringPolicyId") == policy_id, (
        "the accepted modify answered for another policy"
    )
    seen = _await(lambda: (_policy(ec2, policy_id) or {}).get("MiddleboxAttachmentIds", []),
                  lambda ids: ids == [att_id], "the added middlebox attachment", wait_s)
    assert seen == [att_id], f"the policy lists {len(seen)} middleboxes after the add"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
