"""transit-gateway-policy-table-entries-filters-select-matching-rules."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-policy-table-entries-filters-select-matching-rules"
GROUP = "transit-gateway"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_transit_gateway(ec2, tgw_id):
    """Delete the transit gateway and wait until it reads deleted, so it no longer holds a slot."""
    ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    deadline = time.monotonic() + 540
    pause = 2.0
    while True:
        found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
        if not found or found[0]["State"] == "deleted":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"transit gateway still {found[0]['State']!r} after 540s")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _wait_for(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _tgw_state(ec2, tgw_id):
    found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    return found[0]["State"] if found else None


def _route_table_state(ec2, rt_id):
    found = ec2.describe_transit_gateway_route_tables(TransitGatewayRouteTableIds=[rt_id])[
        "TransitGatewayRouteTables"
    ]
    return found[0]["State"] if found else None


def _policy_table_state(ec2, pt_id):
    found = ec2.describe_transit_gateway_policy_tables(TransitGatewayPolicyTableIds=[pt_id])[
        "TransitGatewayPolicyTables"
    ]
    return found[0]["State"] if found else None


def _delete_route_table(ec2, rt_id):
    ec2.delete_transit_gateway_route_table(TransitGatewayRouteTableId=rt_id)
    _wait_for(lambda: _route_table_state(ec2, rt_id), lambda s: s in (None, "deleted"),
              f"route table {rt_id} deleted", 120)


def _delete_policy_table(ec2, pt_id):
    ec2.delete_transit_gateway_policy_table(TransitGatewayPolicyTableId=pt_id)
    _wait_for(lambda: _policy_table_state(ec2, pt_id), lambda s: s in (None, "deleted"),
              f"policy table {pt_id} deleted", 120)


def _rule_numbers(ec2, pt_id, filters=None):
    kwargs = {"TransitGatewayPolicyTableId": pt_id}
    if filters is not None:
        kwargs["Filters"] = filters
    numbers = []
    while True:
        page = ec2.get_transit_gateway_policy_table_entries(**kwargs)
        numbers.extend(e["PolicyRuleNumber"] for e in page["TransitGatewayPolicyTableEntries"])
        token = page.get("NextToken")
        if not token:
            return sorted(numbers)
        kwargs["NextToken"] = token


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetTransitGatewayPolicyTableEntries filters select exactly the entries whose rule, target or
    match criteria carry the filtered value; values within a filter OR, separate filters AND.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/tgw-policy-tables-view.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-tgwpf-")
    tag = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]

    tgw = ec2.create_transit_gateway(
        Description=name,
        TagSpecifications=[{"ResourceType": "transit-gateway", "Tags": tag}],
    )["TransitGateway"]
    tgw_id = tgw["TransitGatewayId"]
    ctx.on_cleanup(_teardown(lambda: _drop_transit_gateway(ec2, tgw_id),
                             "InvalidTransitGatewayID.NotFound"))
    assert tgw_id.startswith("tgw-"), f"transit gateway id has an unexpected shape: {tgw_id!r}"
    _wait_for(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "available",
              "transit gateway available", 600)

    route_tables = []
    for _ in range(2):
        rt_id = ec2.create_transit_gateway_route_table(
            TransitGatewayId=tgw_id,
            TagSpecifications=[{"ResourceType": "transit-gateway-route-table", "Tags": tag}],
        )["TransitGatewayRouteTable"]["TransitGatewayRouteTableId"]
        ctx.on_cleanup(_teardown(lambda r=rt_id: _delete_route_table(ec2, r),
                                 "InvalidRouteTableID.NotFound"))
        assert rt_id.startswith("tgw-rtb-"), f"route table id has an unexpected shape: {rt_id!r}"
        route_tables.append(rt_id)
    for rt_id in route_tables:
        _wait_for(lambda r=rt_id: _route_table_state(ec2, r), lambda s: s == "available",
                  f"route table {rt_id} available", 300)
    rt_a, rt_b = route_tables

    pt_id = ec2.create_transit_gateway_policy_table(
        TransitGatewayId=tgw_id,
        TagSpecifications=[{"ResourceType": "transit-gateway-policy-table", "Tags": tag}],
    )["TransitGatewayPolicyTable"]["TransitGatewayPolicyTableId"]
    ctx.on_cleanup(_teardown(lambda: _delete_policy_table(ec2, pt_id),
                             "InvalidTransitGatewayPolicyTableId.NotFound"))
    assert pt_id.startswith("tgw-ptb-"), f"policy table id has an unexpected shape: {pt_id!r}"
    _wait_for(lambda: _policy_table_state(ec2, pt_id), lambda s: s == "available",
              "policy table available", 300)

    rules = {
        "10": ({"SourceCidrBlock": "10.60.0.0/16", "SourcePortRange": "*",
                "DestinationCidrBlock": "10.61.0.0/16", "DestinationPortRange": "443",
                "Protocol": "6"}, rt_a),
        "20": ({"SourceCidrBlock": "10.62.0.0/16", "SourcePortRange": "1024-65535",
                "DestinationCidrBlock": "10.61.0.0/16", "DestinationPortRange": "53",
                "Protocol": "17"}, rt_b),
        "30": ({"SourceCidrBlock": "10.60.0.0/16", "SourcePortRange": "*",
                "DestinationCidrBlock": "10.63.0.0/16", "DestinationPortRange": "*",
                "Protocol": "1"}, rt_b),
    }
    for number, (rule, target) in rules.items():
        created = ec2.create_transit_gateway_policy_table_entry(
            TransitGatewayPolicyTableId=pt_id, PolicyRuleNumber=number,
            PolicyRule=rule, TargetRouteTableId=target,
        )["TransitGatewayPolicyTableEntry"]
        ctx.on_cleanup(_teardown(
            lambda n=number: ec2.delete_transit_gateway_policy_table_entry(
                TransitGatewayPolicyTableId=pt_id, PolicyRuleNumber=n),
            "InvalidTransitGatewayPolicyTableEntry.NotFound",
            "InvalidTransitGatewayPolicyTableId.NotFound"))
        assert created["PolicyRuleNumber"] == number, (
            f"created entry carries rule number {created['PolicyRuleNumber']!r}, sent {number!r}"
        )

    _wait_for(lambda: _rule_numbers(ec2, pt_id), lambda got: got == ["10", "20", "30"],
              "all three entries listed", 120)

    cases = [
        ([{"Name": "policy-rule-number", "Values": ["20"]}], ["20"]),
        ([{"Name": "target-route-table-id", "Values": [rt_b]}], ["20", "30"]),
        ([{"Name": "policy-rule.source-ip", "Values": ["10.60.0.0/16"]}], ["10", "30"]),
        ([{"Name": "policy-rule.destination-ip", "Values": ["10.61.0.0/16"]}], ["10", "20"]),
        ([{"Name": "policy-rule.source-port", "Values": ["1024-65535"]}], ["20"]),
        ([{"Name": "policy-rule.destination-port", "Values": ["443"]}], ["10"]),
        ([{"Name": "policy-rule.protocol", "Values": ["6", "17"]}], ["10", "20"]),
        ([{"Name": "policy-rule.protocol", "Values": ["47"]}], []),
        ([{"Name": "target-route-table-id", "Values": [rt_b]},
          {"Name": "policy-rule.source-ip", "Values": ["10.60.0.0/16"]}], ["30"]),
    ]
    for filters, expected in cases:
        got = _rule_numbers(ec2, pt_id, filters)
        shown = [{"Name": f["Name"], "Values": ["<route table b>" if v == rt_b else v
                                                for v in f["Values"]]} for f in filters]
        assert got == expected, f"filters {shown!r} selected rules {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
