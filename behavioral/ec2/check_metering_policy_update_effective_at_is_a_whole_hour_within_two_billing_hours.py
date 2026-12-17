"""metering-policy-update-effective-at-is-a-whole-hour-within-two-billing-hours."""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metering-policy-update-effective-at-is-a-whole-hour-within-two-billing-hours"
GROUP = "transit-gateway-metering"
SERVICES = ["ec2"]

# Changes to a metering policy apply from a billing-hour boundary, at most two billing hours out.
BILLING_WINDOW = timedelta(hours=2)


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


def _deadline_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _await(read, done, label: str, budget_s: float):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    stop = time.monotonic() + budget_s
    seen = None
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


def _server_time(response) -> datetime:
    return parsedate_to_datetime(response["ResponseMetadata"]["HTTPHeaders"]["date"])


def _assert_billing_hour(effective, sent_at: datetime, what: str) -> datetime:
    """``effective`` falls on a whole hour after ``sent_at`` and at most two billing hours out."""
    assert isinstance(effective, datetime), f"{what}: UpdateEffectiveAt is {effective!r}, not a timestamp"
    at = effective.astimezone(timezone.utc)
    assert (at.minute, at.second, at.microsecond) == (0, 0, 0), (
        f"{what}: UpdateEffectiveAt {at.isoformat()} is not on a billing-hour boundary"
    )
    assert sent_at < at <= sent_at + BILLING_WINDOW, (
        f"{what}: UpdateEffectiveAt {at.isoformat()} is outside the next two billing hours after "
        f"the request at {sent_at.isoformat()}"
    )
    return at


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every metering policy change reports UpdateEffectiveAt on a whole hour within the next two
    billing hours of the request, and the policy read back once settled carries that same instant.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/metering-policy-edit.html"""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-mpeff-")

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
    _await(lambda: ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"][0]["State"],
           lambda s: s == "available", "transit gateway available", _deadline_s(ctx, 480.0))

    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=_labels("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _while_busy(lambda: ec2.delete_vpc(VpcId=vpc_id)), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, "vpc")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the region reported no available Availability Zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.61.4.0/24", AvailabilityZone=zones[0],
        TagSpecifications=_labels("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _while_busy(lambda: ec2.delete_subnet(SubnetId=subnet_id)),
                             "InvalidSubnetID.NotFound"))
    _shaped(subnet_id, "subnet")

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

    created = ec2.create_transit_gateway_metering_policy(
        TransitGatewayId=tgw_id, TagSpecifications=_labels("transit-gateway-metering-policy", name))
    policy_id = created["TransitGatewayMeteringPolicy"]["TransitGatewayMeteringPolicyId"]

    def drop_policy() -> None:
        ec2.delete_transit_gateway_metering_policy(TransitGatewayMeteringPolicyId=policy_id)
        _await_removed(
            lambda: next(iter(ec2.describe_transit_gateway_metering_policies(
                TransitGatewayMeteringPolicyIds=[policy_id])["TransitGatewayMeteringPolicies"]), {}).get("State"),
            "InvalidTransitGatewayMeteringPolicyId.NotFound", "metering policy")

    ctx.on_cleanup(_teardown(drop_policy, "InvalidTransitGatewayMeteringPolicyId.NotFound"))
    _shaped(policy_id, "tgw-mp")
    _assert_billing_hour(created["TransitGatewayMeteringPolicy"].get("UpdateEffectiveAt"),
                         _server_time(created), "CreateTransitGatewayMeteringPolicy")

    def read_policy() -> dict:
        return ec2.describe_transit_gateway_metering_policies(
            TransitGatewayMeteringPolicyIds=[policy_id])["TransitGatewayMeteringPolicies"][0]

    _await(read_policy, lambda p: p["State"] == "available", "new policy available", _deadline_s(ctx, 300.0))
    _await(lambda: ec2.describe_transit_gateway_vpc_attachments(
        TransitGatewayAttachmentIds=[attachment_id])["TransitGatewayVpcAttachments"][0]["State"],
        lambda s: s == "available", "VPC attachment available", _deadline_s(ctx, 480.0))

    added = ec2.modify_transit_gateway_metering_policy(
        TransitGatewayMeteringPolicyId=policy_id, AddMiddleboxAttachmentIds=[attachment_id])
    add_view = added["TransitGatewayMeteringPolicy"]
    assert add_view.get("MiddleboxAttachmentIds") == [attachment_id], (
        f"the add response lists middlebox attachments {add_view.get('MiddleboxAttachmentIds')!r}, "
        f"expected only the added one"
    )
    add_at = _assert_billing_hour(add_view.get("UpdateEffectiveAt"), _server_time(added), "adding a middlebox")
    settled = _await(read_policy, lambda p: p["State"] == "available", "policy settles after the add",
                     _deadline_s(ctx, 300.0))
    assert settled.get("MiddleboxAttachmentIds") == [attachment_id], (
        f"after the add the policy reads middlebox attachments {settled.get('MiddleboxAttachmentIds')!r}"
    )
    read_at = settled.get("UpdateEffectiveAt")
    assert read_at is not None and read_at.astimezone(timezone.utc) == add_at, (
        f"the settled policy reads UpdateEffectiveAt {read_at!r}, the add reported {add_at.isoformat()}"
    )

    removed = ec2.modify_transit_gateway_metering_policy(
        TransitGatewayMeteringPolicyId=policy_id, RemoveMiddleboxAttachmentIds=[attachment_id])
    remove_view = removed["TransitGatewayMeteringPolicy"]
    assert not remove_view.get("MiddleboxAttachmentIds"), (
        f"the remove response still lists {remove_view.get('MiddleboxAttachmentIds')!r}"
    )
    remove_at = _assert_billing_hour(remove_view.get("UpdateEffectiveAt"), _server_time(removed),
                                     "removing a middlebox")
    final = _await(read_policy, lambda p: p["State"] == "available", "policy settles after the remove",
                   _deadline_s(ctx, 300.0))
    assert not final.get("MiddleboxAttachmentIds"), (
        f"after the remove the policy still reads {final.get('MiddleboxAttachmentIds')!r}"
    )
    final_at = final.get("UpdateEffectiveAt")
    assert final_at is not None and final_at.astimezone(timezone.utc) == remove_at, (
        f"the settled policy reads UpdateEffectiveAt {final_at!r}, the remove reported {remove_at.isoformat()}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
