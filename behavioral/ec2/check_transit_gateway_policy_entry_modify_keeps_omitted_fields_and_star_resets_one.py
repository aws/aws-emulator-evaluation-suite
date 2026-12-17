"""transit-gateway-policy-entry-modify-keeps-omitted-fields-and-star-resets-one."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-policy-entry-modify-keeps-omitted-fields-and-star-resets-one"
GROUP = "transit-gateway-policy"
SERVICES = ["ec2"]

_RULE = "100"
_FIELDS = ("SourceCidrBlock", "SourcePortRange", "DestinationCidrBlock", "DestinationPortRange",
           "Protocol")
_START = {
    "SourceCidrBlock": "10.40.0.0/16",
    "SourcePortRange": "1024-65535",
    "DestinationCidrBlock": "192.168.0.0/16",
    "DestinationPortRange": "443",
    "Protocol": "6",
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _labels(kind: str, label: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]


def _until(read, ready, what: str, budget_s: float = 300.0):
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if ready(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _while_settling(call):
    """Run ``call``, retrying a bounded number of times while the gateway is still settling."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "IncorrectState" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 15))


def _tgw_state(ec2, tgw_id):
    return ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"][0]["State"]


def _route_table_state(ec2, rt_id):
    return ec2.describe_transit_gateway_route_tables(
        TransitGatewayRouteTableIds=[rt_id]
    )["TransitGatewayRouteTables"][0]["State"]


def _policy_table_state(ec2, pt_id):
    found = ec2.describe_transit_gateway_policy_tables(
        Filters=[{"Name": "transit-gateway-policy-table-id", "Values": [pt_id]}]
    )["TransitGatewayPolicyTables"]
    return found[0]["State"] if found else "deleted"


def _drop_route_table(ec2, rt_id):
    ec2.delete_transit_gateway_route_table(TransitGatewayRouteTableId=rt_id)
    _until(lambda: _route_table_state(ec2, rt_id), lambda s: s == "deleted", "route table deleted")


def _drop_policy_table(ec2, pt_id):
    ec2.delete_transit_gateway_policy_table(TransitGatewayPolicyTableId=pt_id)
    _until(lambda: _policy_table_state(ec2, pt_id), lambda s: s == "deleted",
           "policy table deleted")


def _entry_rule(ec2, pt_id) -> dict | None:
    entries = ec2.get_transit_gateway_policy_table_entries(
        TransitGatewayPolicyTableId=pt_id
    )["TransitGatewayPolicyTableEntries"]
    for entry in entries:
        if entry.get("PolicyRuleNumber") == _RULE:
            rule = entry.get("PolicyRule", {})
            return {f: rule.get(f) for f in _FIELDS}
    return None


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Modifying a policy table entry changes only the rule fields it names: omitted ones keep
    their values, and a field set to '*' alone goes back to matching any value.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/tgw-policy-tables-entry-modify.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-tgwpol-")

    tgw_id = ec2.create_transit_gateway(
        Description=label, TagSpecifications=_labels("transit-gateway", label)
    )["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_transit_gateway(TransitGatewayId=tgw_id),
                             "InvalidTransitGatewayID.NotFound"))
    assert re.fullmatch(r"tgw-[0-9a-f]{8,17}", tgw_id), f"transit gateway id {tgw_id!r}"
    _until(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "available", "transit gateway available")

    rt_id = _while_settling(lambda: ec2.create_transit_gateway_route_table(
        TransitGatewayId=tgw_id, TagSpecifications=_labels("transit-gateway-route-table", label),
    ))["TransitGatewayRouteTable"]["TransitGatewayRouteTableId"]
    ctx.on_cleanup(_teardown(lambda: _drop_route_table(ec2, rt_id), "InvalidRouteTableID.NotFound"))
    assert re.fullmatch(r"tgw-rtb-[0-9a-f]{8,17}", rt_id), f"route table id {rt_id!r}"

    pt_id = _while_settling(lambda: ec2.create_transit_gateway_policy_table(
        TransitGatewayId=tgw_id, TagSpecifications=_labels("transit-gateway-policy-table", label),
    ))["TransitGatewayPolicyTable"]["TransitGatewayPolicyTableId"]
    ctx.on_cleanup(_teardown(lambda: _drop_policy_table(ec2, pt_id),
                             "InvalidTransitGatewayPolicyTableId.NotFound"))
    assert re.fullmatch(r"tgw-ptb-[0-9a-f]{8,17}", pt_id), f"policy table id {pt_id!r}"
    _until(lambda: _route_table_state(ec2, rt_id), lambda s: s == "available",
           "route table available")
    _until(lambda: _policy_table_state(ec2, pt_id), lambda s: s == "available",
           "policy table available")

    ec2.create_transit_gateway_policy_table_entry(
        TransitGatewayPolicyTableId=pt_id, PolicyRuleNumber=_RULE, PolicyRule=dict(_START),
        TargetRouteTableId=rt_id,
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_transit_gateway_policy_table_entry(
        TransitGatewayPolicyTableId=pt_id, PolicyRuleNumber=_RULE),
        "InvalidTransitGatewayPolicyTableEntryId.NotFound"))
    created = _until(lambda: _entry_rule(ec2, pt_id), lambda r: r == _START, "entry readable")
    assert created == _START, f"the new entry reads {created!r}"

    narrowed = dict(_START, SourceCidrBlock="10.41.0.0/16")
    ec2.modify_transit_gateway_policy_table_entry(
        TransitGatewayPolicyTableId=pt_id, PolicyRuleNumber=_RULE,
        PolicyRule={"SourceCidrBlock": "10.41.0.0/16"},
    )
    after_source = _until(lambda: _entry_rule(ec2, pt_id),
                          lambda r: r is not None and r["SourceCidrBlock"] != "10.40.0.0/16",
                          "source change visible", 120)
    assert after_source == narrowed, (
        f"naming only SourceCidrBlock left the rule as {after_source!r}, expected {narrowed!r}"
    )

    widened = dict(narrowed, DestinationPortRange="*")
    ec2.modify_transit_gateway_policy_table_entry(
        TransitGatewayPolicyTableId=pt_id, PolicyRuleNumber=_RULE,
        PolicyRule={"DestinationPortRange": "*"},
    )
    after_star = _until(lambda: _entry_rule(ec2, pt_id),
                        lambda r: r is not None and r["DestinationPortRange"] != "443",
                        "destination port reset visible", 120)
    assert after_star == widened, (
        f"setting DestinationPortRange to '*' left the rule as {after_star!r}, expected {widened!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
