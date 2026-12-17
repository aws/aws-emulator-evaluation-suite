"""tgw-policy-entry-modify-unlisted-protocol-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tgw-policy-entry-modify-unlisted-protocol-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

_RULE_NUMBER = "100"
_RULE_FIELDS = ("SourceCidrBlock", "SourcePortRange", "DestinationCidrBlock", "DestinationPortRange", "Protocol")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped(value: str, pattern: str, what: str) -> str:
    """``value`` once it matches the id shape ``pattern`` in full; a malformed id fails, naming it."""
    assert re.fullmatch(pattern, value), f"{what} {value!r} does not match {pattern}"
    return value


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _wait_for(read, done, budget_s: float, what: str):
    """Poll ``read()`` every 2 s until ``done(value)``; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _while_settling(fn):
    """Run ``fn``; a gateway that just went available may answer IncorrectState for a short while."""
    delay = 2.0
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "IncorrectState" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _gone_or_deleted(read):
    """True once ``read()`` lists nothing or a 'deleted' resource; a not-found error also counts."""
    try:
        found = read()
    except ClientError as exc:
        if exc.response["Error"]["Code"].endswith(".NotFound"):
            return True
        raise
    return not found or found[0]["State"] == "deleted"


def _entry(ec2, table_id: str) -> dict | None:
    rows = ec2.get_transit_gateway_policy_table_entries(TransitGatewayPolicyTableId=table_id)[
        "TransitGatewayPolicyTableEntries"
    ]
    return next((r for r in rows if r.get("PolicyRuleNumber") == _RULE_NUMBER), None)


def _error(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _rule(entry: dict) -> dict:
    rule = entry.get("PolicyRule") or {}
    return {k: rule.get(k) for k in _RULE_FIELDS}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A policy rule Protocol outside 1, 6, 17, 47 and * is refused and leaves the entry as it was;
    the legal neighbour 47 (GRE) is then accepted and read back.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/tgw-policy-tables-entry-modify.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-tgwpr-")

    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]

    tgw = ec2.create_transit_gateway(Description=name, TagSpecifications=spec("transit-gateway"))[
        "TransitGateway"
    ]["TransitGatewayId"]

    def delete_tgw(tid=tgw):
        ec2.delete_transit_gateway(TransitGatewayId=tid)
        _wait_for(
            lambda: _gone_or_deleted(lambda: ec2.describe_transit_gateways(TransitGatewayIds=[tid])["TransitGateways"]),
            bool, _cap(ctx, 600.0), f"transit gateway {tid} deleted",
        )

    ctx.on_cleanup(_teardown(delete_tgw, "InvalidTransitGatewayID.NotFound"))
    _shaped(tgw, r"tgw-[0-9a-f]+", "CreateTransitGateway returned TransitGatewayId")
    _wait_for(
        lambda: ec2.describe_transit_gateways(TransitGatewayIds=[tgw])["TransitGateways"][0]["State"],
        lambda s: s == "available", _cap(ctx, 600.0), "transit gateway available",
    )

    first_rt = _while_settling(
        lambda: ec2.create_transit_gateway_route_table(
            TransitGatewayId=tgw, TagSpecifications=spec("transit-gateway-route-table")
        )
    )["TransitGatewayRouteTable"]["TransitGatewayRouteTableId"]

    def delete_rt(rid=first_rt):
        ec2.delete_transit_gateway_route_table(TransitGatewayRouteTableId=rid)
        _wait_for(
            lambda: _gone_or_deleted(
                lambda: ec2.describe_transit_gateway_route_tables(TransitGatewayRouteTableIds=[rid])[
                    "TransitGatewayRouteTables"
                ]
            ),
            bool, _cap(ctx, 300.0), f"route table {rid} deleted",
        )

    ctx.on_cleanup(_teardown(delete_rt, "InvalidRouteTableID.NotFound"))
    _shaped(first_rt, r"tgw-rtb-[0-9a-f]+", "CreateTransitGatewayRouteTable returned TransitGatewayRouteTableId")
    _wait_for(
        lambda: ec2.describe_transit_gateway_route_tables(TransitGatewayRouteTableIds=[first_rt])[
            "TransitGatewayRouteTables"
        ][0]["State"],
        lambda s: s == "available", _cap(ctx, 300.0), "route table available",
    )

    table = _while_settling(
        lambda: ec2.create_transit_gateway_policy_table(
            TransitGatewayId=tgw, TagSpecifications=spec("transit-gateway-policy-table")
        )
    )["TransitGatewayPolicyTable"]["TransitGatewayPolicyTableId"]

    def delete_table(pid=table):
        ec2.delete_transit_gateway_policy_table(TransitGatewayPolicyTableId=pid)
        _wait_for(
            lambda: _gone_or_deleted(
                lambda: ec2.describe_transit_gateway_policy_tables(TransitGatewayPolicyTableIds=[pid])[
                    "TransitGatewayPolicyTables"
                ]
            ),
            bool, _cap(ctx, 300.0), f"policy table {pid} deleted",
        )

    ctx.on_cleanup(_teardown(delete_table, "InvalidTransitGatewayPolicyTableId.NotFound"))
    _shaped(table, r"tgw-ptb-[0-9a-f]+", "CreateTransitGatewayPolicyTable returned TransitGatewayPolicyTableId")
    _wait_for(
        lambda: ec2.describe_transit_gateway_policy_tables(TransitGatewayPolicyTableIds=[table])[
            "TransitGatewayPolicyTables"
        ][0]["State"],
        lambda s: s == "available", _cap(ctx, 300.0), "policy table available",
    )

    original = {
        "SourceCidrBlock": "10.40.0.0/16",
        "SourcePortRange": "*",
        "DestinationCidrBlock": "192.168.0.0/16",
        "DestinationPortRange": "*",
        "Protocol": "6",
    }
    ec2.create_transit_gateway_policy_table_entry(
        TransitGatewayPolicyTableId=table, PolicyRuleNumber=_RULE_NUMBER,
        PolicyRule=original, TargetRouteTableId=first_rt,
    )
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_transit_gateway_policy_table_entry(
            TransitGatewayPolicyTableId=table, PolicyRuleNumber=_RULE_NUMBER
        ),
        "InvalidTransitGatewayPolicyTableEntry.NotFound",
    ))
    _wait_for(lambda: _entry(ec2, table), lambda e: e is not None and _rule(e) == original,
              _cap(ctx, 120.0), "the created entry listed with its rule")

    # 50 is a real IP protocol number (ESP), but not one a policy rule accepts.
    refused = _error(lambda: ec2.modify_transit_gateway_policy_table_entry(
        TransitGatewayPolicyTableId=table, PolicyRuleNumber=_RULE_NUMBER, PolicyRule={"Protocol": "50"},
    ))
    expected = ("InvalidParameterValue", "Protocol must be one of ICMP (1), TCP (6), UDP (17), GRE (47), or '*'")
    assert refused == expected, f"Protocol 50 was answered {refused!r}; expected {expected!r}"

    after = _entry(ec2, table)
    assert after is not None and _rule(after) == original and after.get("TargetRouteTableId") == first_rt, (
        f"after the refused modify the entry reads {after!r}; it must still hold {original!r} "
        f"targeting the route table it was created with"
    )

    accepted = ec2.modify_transit_gateway_policy_table_entry(
        TransitGatewayPolicyTableId=table, PolicyRuleNumber=_RULE_NUMBER, PolicyRule={"Protocol": "47"},
    )["TransitGatewayPolicyTableEntry"]
    gre = dict(original, Protocol="47")
    assert _rule(accepted) == gre, f"Protocol 47 answered rule {_rule(accepted)!r}; expected {gre!r}"
    listed = _wait_for(lambda: _entry(ec2, table), lambda e: e is not None and _rule(e) == gre,
                       _cap(ctx, 120.0), "the listed entry carrying Protocol 47")
    assert listed.get("TargetRouteTableId") == first_rt, (
        f"the GRE entry targets {listed.get('TargetRouteTableId')!r}, not its original route table"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
