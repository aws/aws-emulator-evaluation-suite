"""transit-gateway-policy-table-entry-duplicate-rule-number-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-policy-table-entry-duplicate-rule-number-rejected"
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


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


def _until(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _state(describe, key, ids_arg, resource_id):
    found = describe(**{ids_arg: [resource_id]})[key]
    return found[0]["State"] if found else None


def _entries(ec2, pt_id):
    """Every entry of the policy table, keyed by rule number."""
    kwargs = {"TransitGatewayPolicyTableId": pt_id}
    out = {}
    while True:
        page = ec2.get_transit_gateway_policy_table_entries(**kwargs)
        for entry in page["TransitGatewayPolicyTableEntries"]:
            out[entry["PolicyRuleNumber"]] = entry
        if not page.get("NextToken"):
            return out
        kwargs["NextToken"] = page["NextToken"]


def _policy_table(ctx, ec2, label):
    """A transit gateway with one route table and one policy table, all available."""
    name = ctx.unique_name(label)
    tag = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]
    tgw_id = ec2.create_transit_gateway(
        Description=name, TagSpecifications=[{"ResourceType": "transit-gateway", "Tags": tag}],
    )["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(_teardown(lambda: _drop_transit_gateway(ec2, tgw_id),
                             "InvalidTransitGatewayID.NotFound"))
    assert tgw_id.startswith("tgw-"), f"transit gateway id has an unexpected shape: {tgw_id!r}"
    _until(lambda: _state(ec2.describe_transit_gateways, "TransitGateways",
                          "TransitGatewayIds", tgw_id),
           lambda s: s == "available", "transit gateway available", 600)

    rt_id = ec2.create_transit_gateway_route_table(
        TransitGatewayId=tgw_id,
        TagSpecifications=[{"ResourceType": "transit-gateway-route-table", "Tags": tag}],
    )["TransitGatewayRouteTable"]["TransitGatewayRouteTableId"]

    def _drop_route_table():
        ec2.delete_transit_gateway_route_table(TransitGatewayRouteTableId=rt_id)
        _until(lambda: _state(ec2.describe_transit_gateway_route_tables,
                              "TransitGatewayRouteTables", "TransitGatewayRouteTableIds", rt_id),
               lambda s: s in (None, "deleted"), "route table deleted", 120)

    ctx.on_cleanup(_teardown(_drop_route_table, "InvalidRouteTableID.NotFound"))
    assert rt_id.startswith("tgw-rtb-"), f"route table id has an unexpected shape: {rt_id!r}"
    _until(lambda: _state(ec2.describe_transit_gateway_route_tables, "TransitGatewayRouteTables",
                          "TransitGatewayRouteTableIds", rt_id),
           lambda s: s == "available", "route table available", 300)

    pt_id = ec2.create_transit_gateway_policy_table(
        TransitGatewayId=tgw_id,
        TagSpecifications=[{"ResourceType": "transit-gateway-policy-table", "Tags": tag}],
    )["TransitGatewayPolicyTable"]["TransitGatewayPolicyTableId"]

    def _drop_policy_table():
        ec2.delete_transit_gateway_policy_table(TransitGatewayPolicyTableId=pt_id)
        _until(lambda: _state(ec2.describe_transit_gateway_policy_tables,
                              "TransitGatewayPolicyTables", "TransitGatewayPolicyTableIds", pt_id),
               lambda s: s in (None, "deleted"), "policy table deleted", 120)

    ctx.on_cleanup(_teardown(_drop_policy_table, "InvalidTransitGatewayPolicyTableId.NotFound"))
    assert pt_id.startswith("tgw-ptb-"), f"policy table id has an unexpected shape: {pt_id!r}"
    _until(lambda: _state(ec2.describe_transit_gateway_policy_tables, "TransitGatewayPolicyTables",
                          "TransitGatewayPolicyTableIds", pt_id),
           lambda s: s == "available", "policy table available", 300)
    return pt_id, rt_id


def _forget_entry(ctx, ec2, pt_id, number):
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_transit_gateway_policy_table_entry(
            TransitGatewayPolicyTableId=pt_id, PolicyRuleNumber=number),
        "InvalidTransitGatewayPolicyTableEntry.NotFound",
        "InvalidTransitGatewayPolicyTableId.NotFound"))


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second policy table entry under a rule number already in use is refused and leaves the first
    entry's match criteria intact; the same criteria under a free rule number are accepted.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/tgw-policy-tables-concepts.html
    """
    ec2 = ctx.client("ec2")
    pt_id, rt_id = _policy_table(ctx, ec2, "sim2real-tgwdup-")
    first = {"SourceCidrBlock": "10.74.0.0/16", "SourcePortRange": "*",
             "DestinationCidrBlock": "10.75.0.0/16", "DestinationPortRange": "22",
             "Protocol": "6"}
    second = dict(first, SourceCidrBlock="10.76.0.0/16", DestinationPortRange="*", Protocol="*")

    _forget_entry(ctx, ec2, pt_id, "5")
    ec2.create_transit_gateway_policy_table_entry(
        TransitGatewayPolicyTableId=pt_id, PolicyRuleNumber="5",
        PolicyRule=first, TargetRouteTableId=rt_id)
    _until(lambda: _entries(ec2, pt_id), lambda got: "5" in got, "rule 5 listed", 120)

    code, message = _refusal(lambda: ec2.create_transit_gateway_policy_table_entry(
        TransitGatewayPolicyTableId=pt_id, PolicyRuleNumber="5",
        PolicyRule=second, TargetRouteTableId=rt_id))
    expected = ("TransitGatewayPolicyTableEntryAlreadyExists",
                f"Policy rule number 5 already exists in Transit Gateway Policy Table {pt_id}.")
    assert (code, message) == expected, f"refusal was {(code, message)!r}, expected {expected!r}"
    kept = _entries(ec2, pt_id)["5"]["PolicyRule"]
    assert (kept["SourceCidrBlock"], kept["DestinationPortRange"], kept["Protocol"]) == (
        "10.74.0.0/16", "22", "6"), f"rule 5 after the refused duplicate reads {kept!r}"

    _forget_entry(ctx, ec2, pt_id, "6")
    ec2.create_transit_gateway_policy_table_entry(
        TransitGatewayPolicyTableId=pt_id, PolicyRuleNumber="6",
        PolicyRule=second, TargetRouteTableId=rt_id)
    listed = _until(lambda: _entries(ec2, pt_id), lambda got: "6" in got, "rule 6 listed", 120)
    assert sorted(listed) == ["5", "6"], f"policy table lists rules {sorted(listed)!r}"
    assert listed["6"]["PolicyRule"]["SourceCidrBlock"] == "10.76.0.0/16", (
        f"rule 6 reads back {listed['6']['PolicyRule']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
