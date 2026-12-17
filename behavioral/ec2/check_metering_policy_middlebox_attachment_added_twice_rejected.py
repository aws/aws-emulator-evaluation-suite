"""metering-policy-middlebox-attachment-added-twice-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metering-policy-middlebox-attachment-added-twice-rejected"
GROUP = "transit-gateway-metering"
SERVICES = ["ec2"]

POLICY_GONE = "InvalidTransitGatewayMeteringPolicyId.NotFound"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the resource's own not-found raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """(Code, Message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _deadline_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _await(read, done, label: str, budget_s: float):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    stop = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached within {budget_s:.0f}s, last read {seen!r}")
        time.sleep(2.0)


def _await_removed(read_state, gone_code: str, label: str, budget_s: float = 480.0) -> None:
    """Poll a deleted resource until it reads ``deleted`` or answers its not-found code."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            state = read_state()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == gone_code:
                return
            raise
        if state in (None, "deleted"):
            return
        if time.monotonic() > stop:
            raise AssertionError(f"{label} still {state!r} after {budget_s:.0f}s of waiting")
        time.sleep(2.0)


def _while_busy(call, attempts: int = 10):
    """Repeat ``call`` while a dependent is still going away, with capped backoff."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            busy = exc.response["Error"]["Code"] in ("IncorrectState", "DependencyViolation")
            if not busy or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _shaped(value: str, prefix: str) -> str:
    """``value`` is an EC2 resource id: ``prefix``, a hyphen and 17 lowercase hex digits."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{17}}", value), (
        f"the returned id {value!r} is not of the form {prefix}-<17 hex digits>"
    )
    return value


def _labels(rtype: str, name: str) -> list[dict]:
    return [{"ResourceType": rtype,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": name}]}]


def _policy_state(ec2, policy_id: str):
    found = ec2.describe_transit_gateway_metering_policies(
        TransitGatewayMeteringPolicyIds=[policy_id])["TransitGatewayMeteringPolicies"]
    return found[0]["State"] if found else None


def _estate(ctx, ec2, name: str, cidr: str) -> tuple[str, str]:
    """A transit gateway with one available VPC attachment and an empty metering policy, all torn down."""
    tgw_id = ec2.create_transit_gateway(
        Description=name, TagSpecifications=_labels("transit-gateway", name)
    )["TransitGateway"]["TransitGatewayId"]

    def drop_gateway() -> None:
        _while_busy(lambda: ec2.delete_transit_gateway(TransitGatewayId=tgw_id))
        _await_removed(
            lambda: next(iter(ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]),
                         {}).get("State"),
            "InvalidTransitGatewayID.NotFound", "transit gateway")

    ctx.on_cleanup(_teardown(drop_gateway, "InvalidTransitGatewayID.NotFound"))
    _shaped(tgw_id, "tgw")
    vpc_id = ec2.create_vpc(CidrBlock=f"{cidr}.0.0/16", TagSpecifications=_labels("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _while_busy(lambda: ec2.delete_vpc(VpcId=vpc_id)), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, "vpc")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the region reported no available Availability Zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=f"{cidr}.8.0/24", AvailabilityZone=zones[0],
        TagSpecifications=_labels("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _while_busy(lambda: ec2.delete_subnet(SubnetId=subnet_id)),
                             "InvalidSubnetID.NotFound"))
    _shaped(subnet_id, "subnet")
    _await(lambda: ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"][0]["State"],
           lambda s: s == "available", "transit gateway available", _deadline_s(ctx, 480.0))

    attachment_id = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw_id, VpcId=vpc_id, SubnetIds=[subnet_id],
        TagSpecifications=_labels("transit-gateway-attachment", name),
    )["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]

    def drop_attachment() -> None:
        _while_busy(lambda: ec2.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=attachment_id))
        _await_removed(
            lambda: next(iter(ec2.describe_transit_gateway_vpc_attachments(
                TransitGatewayAttachmentIds=[attachment_id])["TransitGatewayVpcAttachments"]), {}).get("State"),
            "InvalidTransitGatewayAttachmentID.NotFound", "VPC attachment")

    ctx.on_cleanup(_teardown(drop_attachment, "InvalidTransitGatewayAttachmentID.NotFound"))
    _shaped(attachment_id, "tgw-attach")

    policy_id = ec2.create_transit_gateway_metering_policy(
        TransitGatewayId=tgw_id, TagSpecifications=_labels("transit-gateway-metering-policy", name),
    )["TransitGatewayMeteringPolicy"]["TransitGatewayMeteringPolicyId"]

    def drop_policy() -> None:
        ec2.delete_transit_gateway_metering_policy(TransitGatewayMeteringPolicyId=policy_id)
        _await_removed(lambda: _policy_state(ec2, policy_id), POLICY_GONE, "metering policy")

    ctx.on_cleanup(_teardown(drop_policy, POLICY_GONE))
    _shaped(policy_id, "tgw-mp")
    _await(lambda: ec2.describe_transit_gateway_vpc_attachments(
        TransitGatewayAttachmentIds=[attachment_id])["TransitGatewayVpcAttachments"][0]["State"],
        lambda s: s == "available", "VPC attachment available", _deadline_s(ctx, 480.0))
    _await(lambda: _policy_state(ec2, policy_id), lambda s: s == "available",
           "metering policy available", _deadline_s(ctx, 300.0))
    return policy_id, attachment_id


def _settled(ctx, ec2, policy_id: str, label: str) -> dict:
    return _await(
        lambda: ec2.describe_transit_gateway_metering_policies(
            TransitGatewayMeteringPolicyIds=[policy_id])["TransitGatewayMeteringPolicies"][0],
        lambda p: p["State"] == "available", label, _deadline_s(ctx, 300.0))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Adding a middlebox attachment the metering policy already lists is refused with
    InvalidParameterValue and leaves the list as it was; after a remove the same add succeeds.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/create-middlebox-attachment.html"""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-mpdup-")
    policy_id, attachment_id = _estate(ctx, ec2, name, "10.62")

    first = ec2.modify_transit_gateway_metering_policy(
        TransitGatewayMeteringPolicyId=policy_id, AddMiddleboxAttachmentIds=[attachment_id])
    listed = first["TransitGatewayMeteringPolicy"].get("MiddleboxAttachmentIds")
    assert listed == [attachment_id], f"the first add answered middlebox attachments {listed!r}"
    held = _settled(ctx, ec2, policy_id, "policy settles after the first add")
    assert held.get("MiddleboxAttachmentIds") == [attachment_id], (
        f"after the first add the policy reads {held.get('MiddleboxAttachmentIds')!r}"
    )

    got = _refusal(lambda: ec2.modify_transit_gateway_metering_policy(
        TransitGatewayMeteringPolicyId=policy_id, AddMiddleboxAttachmentIds=[attachment_id]))
    want = ("InvalidParameterValue",
            f"The following attachment ids already exist in the metering policy: {attachment_id}")
    assert got == want, f"re-adding a listed middlebox answered {got!r}, expected {want!r}"
    unchanged = _settled(ctx, ec2, policy_id, "policy after the refused add")
    assert unchanged.get("MiddleboxAttachmentIds") == [attachment_id], (
        f"after the refused add the policy reads {unchanged.get('MiddleboxAttachmentIds')!r}, expected one entry"
    )

    ec2.modify_transit_gateway_metering_policy(
        TransitGatewayMeteringPolicyId=policy_id, RemoveMiddleboxAttachmentIds=[attachment_id])
    emptied = _settled(ctx, ec2, policy_id, "policy settles after the remove")
    assert not emptied.get("MiddleboxAttachmentIds"), (
        f"after the remove the policy still reads {emptied.get('MiddleboxAttachmentIds')!r}"
    )
    ec2.modify_transit_gateway_metering_policy(
        TransitGatewayMeteringPolicyId=policy_id, AddMiddleboxAttachmentIds=[attachment_id])
    again = _settled(ctx, ec2, policy_id, "policy settles after the repeated add")
    assert again.get("MiddleboxAttachmentIds") == [attachment_id], (
        f"the add after the remove left the policy reading {again.get('MiddleboxAttachmentIds')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
