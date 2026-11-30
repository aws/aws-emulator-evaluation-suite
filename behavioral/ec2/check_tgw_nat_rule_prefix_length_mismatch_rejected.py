"""tgw-nat-rule-prefix-length-mismatch-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tgw-nat-rule-prefix-length-mismatch-rejected"
GROUP = "transit-gateway-nat"
SERVICES = ["ec2"]

_VPC_CIDR = "10.42.0.0/24"
_SUBNET_CIDR = "10.42.0.0/26"
_GOOD_RULE = {"RuleNumber": 7, "MatchSourceCidr": "10.42.0.0/24", "NatCidr": "100.64.12.0/24"}
_BAD_RULE = {"RuleNumber": 7, "MatchSourceCidr": "10.42.0.0/24", "NatCidr": "100.64.12.0/25"}


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_spec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _await(read, done, what: str, budget_s: float):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _tgw_state(ec2, tgw_id: str) -> str:
    found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    return found[0]["State"] if found else "deleted"


def _attachment_state(ec2, att_id: str) -> str:
    found = ec2.describe_transit_gateway_attachments(
        TransitGatewayAttachmentIds=[att_id])["TransitGatewayAttachments"]
    return found[0]["State"] if found else "deleted"


def _delete_tgw(ec2, tgw_id: str) -> None:
    ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    _await(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "deleted", "gateway deleted", 600)


def _delete_attachment(ec2, att_id: str) -> None:
    ec2.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=att_id)
    _await(lambda: _attachment_state(ec2, att_id), lambda s: s == "deleted",
           "attachment deleted", 600)


def _nat(ec2, att_id: str) -> dict:
    return ec2.get_transit_gateway_attachment_nat_configuration(TransitGatewayAttachmentId=att_id)


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _rules(conf: dict) -> list:
    return sorted((r.get("RuleNumber"), r.get("MatchSourceCidr"), r.get("NatCidr"))
                  for r in conf.get("NatGatewayRules", []))


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A NAT rule whose NatCidr prefix length differs from its MatchSourceCidr is refused and leaves
    the attachment unchanged, while the same rule with an equal prefix length is applied.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-tgwnat-")

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR,
                            TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zone, "the region reported no available Availability Zone"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zone[0],
                                  TagSpecifications=_tag_spec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))

    tgw_id = ec2.create_transit_gateway(
        Description=name, TagSpecifications=_tag_spec("transit-gateway", name),
    )["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(_teardown(lambda: _delete_tgw(ec2, tgw_id), "InvalidTransitGatewayID.NotFound"))
    _await(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "available", "gateway available", 600)

    att_id = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw_id, VpcId=vpc_id, SubnetIds=[subnet_id],
        TagSpecifications=_tag_spec("transit-gateway-attachment", name),
    )["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]
    ctx.on_cleanup(_teardown(lambda: _delete_attachment(ec2, att_id),
                             "InvalidTransitGatewayAttachmentID.NotFound"))
    _await(lambda: _attachment_state(ec2, att_id), lambda s: s == "available",
           "attachment available", 600)

    got = _refusal(lambda: ec2.modify_transit_gateway_attachment_nat_configuration(
        TransitGatewayAttachmentId=att_id, NatGatewaySupport="enable",
        NatGatewayRules=[_BAD_RULE]))
    match_len = _BAD_RULE["MatchSourceCidr"].split("/")[1]
    nat_len = _BAD_RULE["NatCidr"].split("/")[1]
    want_refusal = ("InvalidParameterValue",
                    "MatchSourceCidr and NatCidr must have the same prefix length, "
                    f"got /{match_len} and /{nat_len}")
    assert got == want_refusal, f"refusal was {got!r}, expected {want_refusal!r}"

    unchanged = _nat(ec2, att_id)
    assert unchanged.get("NatGatewaySupport") == "disabled", (
        f"the refused call left NatGatewaySupport {unchanged.get('NatGatewaySupport')!r}")
    assert _rules(unchanged) == [], f"the refused call left rules {_rules(unchanged)!r}"

    want = [(_GOOD_RULE["RuleNumber"], _GOOD_RULE["MatchSourceCidr"], _GOOD_RULE["NatCidr"])]
    ec2.modify_transit_gateway_attachment_nat_configuration(
        TransitGatewayAttachmentId=att_id, NatGatewaySupport="enable",
        NatGatewayRules=[_GOOD_RULE])
    _await(lambda: _nat(ec2, att_id),
           lambda c: c.get("NatGatewaySupport") == "enabled" and _rules(c) == want,
           f"NAT support enabled with rules {want!r}", 600)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
