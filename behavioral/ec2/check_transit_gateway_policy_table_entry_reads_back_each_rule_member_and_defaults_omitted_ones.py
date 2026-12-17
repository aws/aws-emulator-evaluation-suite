"""transit-gateway-policy-table-entry-reads-back-each-rule-member-and-defaults-omitted-ones."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-policy-table-entry-reads-back-each-rule-member-and-defaults-omitted-ones"
GROUP = "transit-gateway-policy-tables"
SERVICES = ["ec2"]

_FULL_RULE = {
    "SourceCidrBlock": "10.60.0.0/16",
    "SourcePortRange": "1024-65535",
    "DestinationCidrBlock": "10.61.0.0/16",
    "DestinationPortRange": "443",
    "Protocol": "6",
}
_RULE_MEMBERS = ("SourceCidrBlock", "SourcePortRange", "DestinationCidrBlock", "DestinationPortRange", "Protocol")


def _budget(ctx, cap):
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    return max(30.0, min(cap, left - 240.0))


def _poll(read, done, budget_s, what):
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {last!r}")
        time.sleep(2)


def _state_or_gone(describe, key, not_found):
    try:
        rows = describe()[key]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == not_found:
            return "deleted"
        raise
    return rows[0]["State"] if rows else "deleted"


def _tgw_state(ec2, tgw_id):
    return _state_or_gone(lambda: ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id]),
                          "TransitGateways", "InvalidTransitGatewayID.NotFound")


def _rt_state(ec2, rt_id):
    return _state_or_gone(
        lambda: ec2.describe_transit_gateway_route_tables(TransitGatewayRouteTableIds=[rt_id]),
        "TransitGatewayRouteTables", "InvalidRouteTableID.NotFound")


def _pt_state(ec2, pt_id):
    return _state_or_gone(
        lambda: ec2.describe_transit_gateway_policy_tables(TransitGatewayPolicyTableIds=[pt_id]),
        "TransitGatewayPolicyTables", "InvalidTransitGatewayPolicyTableId.NotFound")


def _delete_then_wait(delete, state, not_found):
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != not_found:
            raise
    _poll(state, lambda s: s == "deleted", 600.0, "deletion")


def _entries(ec2, pt_id):
    rows = ec2.get_transit_gateway_policy_table_entries(TransitGatewayPolicyTableId=pt_id)
    return {e["PolicyRuleNumber"]: e for e in rows.get("TransitGatewayPolicyTableEntries", [])}


def _delete_entry(ec2, pt_id, number):
    try:
        ec2.delete_transit_gateway_policy_table_entry(TransitGatewayPolicyTableId=pt_id, PolicyRuleNumber=number)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("InvalidTransitGatewayPolicyTableEntry.NotFound",):
            raise


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetTransitGatewayPolicyTableEntries returns each rule member a create set with its value, and
    reads a match attribute the create omitted as any (*), ports included for a non-TCP/UDP rule.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-pbr-")

    def _spec(resource_type):
        return [{"ResourceType": resource_type,
                 "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": name}]}]

    tgw_id = ec2.create_transit_gateway(
        Description=name, TagSpecifications=_spec("transit-gateway"))["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(lambda t=tgw_id: _delete_then_wait(
        lambda: ec2.delete_transit_gateway(TransitGatewayId=t), lambda: _tgw_state(ec2, t),
        "InvalidTransitGatewayID.NotFound"))
    assert tgw_id.startswith("tgw-"), f"transit gateway id {tgw_id!r} has no tgw- prefix"
    _poll(lambda: _tgw_state(ec2, tgw_id), lambda s: s in ("available", "deleted"), _budget(ctx, 900.0),
          "transit gateway available")
    assert _tgw_state(ec2, tgw_id) == "available", "the transit gateway did not become available"

    rt_id = ec2.create_transit_gateway_route_table(
        TransitGatewayId=tgw_id, TagSpecifications=_spec("transit-gateway-route-table"),
    )["TransitGatewayRouteTable"]["TransitGatewayRouteTableId"]
    ctx.on_cleanup(lambda r=rt_id: _delete_then_wait(
        lambda: ec2.delete_transit_gateway_route_table(TransitGatewayRouteTableId=r),
        lambda: _rt_state(ec2, r), "InvalidRouteTableID.NotFound"))
    assert rt_id.startswith("tgw-rtb-"), f"route table id {rt_id!r} has no tgw-rtb- prefix"

    pt_id = ec2.create_transit_gateway_policy_table(
        TransitGatewayId=tgw_id, TagSpecifications=_spec("transit-gateway-policy-table"),
    )["TransitGatewayPolicyTable"]["TransitGatewayPolicyTableId"]
    ctx.on_cleanup(lambda p=pt_id: _delete_then_wait(
        lambda: ec2.delete_transit_gateway_policy_table(TransitGatewayPolicyTableId=p),
        lambda: _pt_state(ec2, p), "InvalidTransitGatewayPolicyTableId.NotFound"))
    assert pt_id.startswith("tgw-ptb-"), f"policy table id {pt_id!r} has no tgw-ptb- prefix"
    _poll(lambda: (_rt_state(ec2, rt_id), _pt_state(ec2, pt_id)), lambda s: s == ("available", "available"),
          _budget(ctx, 300.0), "route and policy tables available")

    cases = {
        "10": _FULL_RULE,
        "20": {"DestinationCidrBlock": "10.62.0.0/16"},
        "30": {"DestinationCidrBlock": "10.63.0.0/16", "Protocol": "1"},
    }
    for number, rule in cases.items():
        ec2.create_transit_gateway_policy_table_entry(
            TransitGatewayPolicyTableId=pt_id, PolicyRuleNumber=number, PolicyRule=rule,
            TargetRouteTableId=rt_id)
        ctx.on_cleanup(lambda n=number: _delete_entry(ec2, pt_id, n))

    entries = _poll(lambda: _entries(ec2, pt_id), lambda e: set(cases) <= set(e), 120.0, "all three entries listed")
    for number, rule in cases.items():
        got = entries[number]
        assert got["State"] == "active", f"entry {number} is in state {got['State']!r}, expected 'active'"
        assert got["TargetRouteTableId"] == rt_id, (
            f"entry {number} targets {got['TargetRouteTableId']!r}, not the route table it was given")
        read = {m: got["PolicyRule"].get(m) for m in _RULE_MEMBERS}
        want = {m: rule.get(m, "*") for m in _RULE_MEMBERS}
        assert read == want, f"entry {number} reads back {read!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
