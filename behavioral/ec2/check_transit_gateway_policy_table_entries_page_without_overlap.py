"""transit-gateway-policy-table-entries-page-without-overlap."""
from __future__ import annotations

import math
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-policy-table-entries-page-without-overlap"
GROUP = "pagination"
SERVICES = ["ec2"]

_RULES = ["110", "220", "330", "440", "550", "660", "770"]
_PAGE = 5


def _checked_id(value, prefix: str, what: str) -> str:
    """Return value once it is prefix and 17 lowercase hex digits, the form of a transit gateway id."""
    if not isinstance(value, str) or re.fullmatch(re.escape(prefix) + "[0-9a-f]{17}", value) is None:
        head, _, tail = value.rpartition("-") if isinstance(value, str) else ("", "", "")
        raise AssertionError(f"{what} is not {prefix}<17 hex digits>: prefix {head!r}, {len(tail)}-character tail")
    return value


def _tags(ctx, kind: str, label: str) -> list:
    return [{
        "ResourceType": kind,
        "Tags": [
            {"Key": "Name", "Value": ctx.unique_name(f"sim2real-{label}-")},
            {"Key": "sim2real", "Value": CHECK},
        ],
    }]


def _wait_for(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _tgw_state(ec2, tgw: str) -> str:
    found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw])["TransitGateways"]
    return found[0]["State"] if found else "absent"


def _route_table_state(ec2, rtb: str) -> str:
    try:
        found = ec2.describe_transit_gateway_route_tables(TransitGatewayRouteTableIds=[rtb])[
            "TransitGatewayRouteTables"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidRouteTableID.NotFound":
            return "absent"
        raise
    return found[0]["State"] if found else "absent"


def _policy_table_state(ec2, ptb: str) -> str:
    try:
        found = ec2.describe_transit_gateway_policy_tables(TransitGatewayPolicyTableIds=[ptb])[
            "TransitGatewayPolicyTables"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidTransitGatewayPolicyTableId.NotFound":
            return "absent"
        raise
    return found[0]["State"] if found else "absent"


def _gone(read, budget_s: float, what: str):
    _wait_for(read, lambda s: s in ("deleted", "absent"), f"{what} deleted", budget_s)


def _key(entry: dict) -> tuple:
    rule = entry["PolicyRule"]
    return (
        entry["PolicyRuleNumber"], entry["TargetRouteTableId"],
        rule.get("SourceCidrBlock"), rule.get("DestinationCidrBlock"), rule.get("Protocol"),
    )


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetTransitGatewayPolicyTableEntries paged at MaxResults 5 returns pages whose concatenation is
    the unpaged list of the table's entries, each entry once, with a token only while more remain.
    """
    ec2 = ctx.client("ec2")
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    budget = max(60.0, min(600.0, left / 4))

    tgw = ec2.create_transit_gateway(
        Description="sim2real policy table paging",
        Options={"DefaultRouteTableAssociation": "disable", "DefaultRouteTablePropagation": "disable"},
        TagSpecifications=_tags(ctx, "transit-gateway", "ptbpage-tgw"),
    )["TransitGateway"]["TransitGatewayId"]
    _checked_id(tgw, "tgw-", "the TransitGatewayId")

    def _delete_tgw(t=tgw):
        try:
            ec2.delete_transit_gateway(TransitGatewayId=t)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidTransitGatewayID.NotFound":
                raise
        _gone(lambda: _tgw_state(ec2, t), 600.0, "transit gateway")

    ctx.on_cleanup(_delete_tgw)
    _wait_for(lambda: _tgw_state(ec2, tgw), lambda s: s == "available", "transit gateway available", budget)

    rtb = ec2.create_transit_gateway_route_table(
        TransitGatewayId=tgw, TagSpecifications=_tags(ctx, "transit-gateway-route-table", "ptbpage-rtb"),
    )["TransitGatewayRouteTable"]["TransitGatewayRouteTableId"]
    _checked_id(rtb, "tgw-rtb-", "the TransitGatewayRouteTableId")

    def _delete_rtb(r=rtb):
        try:
            ec2.delete_transit_gateway_route_table(TransitGatewayRouteTableId=r)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRouteTableID.NotFound":
                raise
        _gone(lambda: _route_table_state(ec2, r), 300.0, "route table")

    ctx.on_cleanup(_delete_rtb)

    ptb = ec2.create_transit_gateway_policy_table(
        TransitGatewayId=tgw, TagSpecifications=_tags(ctx, "transit-gateway-policy-table", "ptbpage-ptb"),
    )["TransitGatewayPolicyTable"]["TransitGatewayPolicyTableId"]
    _checked_id(ptb, "tgw-ptb-", "the TransitGatewayPolicyTableId")

    def _delete_ptb(p=ptb):
        try:
            ec2.delete_transit_gateway_policy_table(TransitGatewayPolicyTableId=p)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidTransitGatewayPolicyTableId.NotFound":
                raise
        _gone(lambda: _policy_table_state(ec2, p), 300.0, "policy table")

    ctx.on_cleanup(_delete_ptb)
    _wait_for(lambda: _route_table_state(ec2, rtb), lambda s: s == "available", "route table available", budget)
    _wait_for(lambda: _policy_table_state(ec2, ptb), lambda s: s == "available", "policy table available", budget)

    for i, rule in enumerate(_RULES):
        ec2.create_transit_gateway_policy_table_entry(
            TransitGatewayPolicyTableId=ptb,
            PolicyRuleNumber=rule,
            TargetRouteTableId=rtb,
            PolicyRule={"SourceCidrBlock": f"10.{60 + i}.0.0/16", "Protocol": "6", "DestinationPortRange": "443"},
        )
        ctx.on_cleanup(_teardown_entry(ec2, ptb, rule))

    def _unpaged():
        return ec2.get_transit_gateway_policy_table_entries(TransitGatewayPolicyTableId=ptb)[
            "TransitGatewayPolicyTableEntries"
        ]

    whole = _wait_for(
        _unpaged,
        lambda got: {e["PolicyRuleNumber"] for e in got} >= set(_RULES)
        and all(e["State"] == "active" for e in got if e["PolicyRuleNumber"] in _RULES),
        "every entry listed active", budget,
    )
    mine = [e for e in whole if e["PolicyRuleNumber"] in _RULES]
    assert sorted(e["PolicyRuleNumber"] for e in mine) == _RULES, (
        f"the unpaged read lists rules {sorted(e['PolicyRuleNumber'] for e in mine)!r}"
    )
    assert all(e["TargetRouteTableId"] == rtb for e in mine), "an entry names another target route table"

    pages = []
    tokens = []
    token = None
    for _ in range(10):
        kwargs = {"TransitGatewayPolicyTableId": ptb, "MaxResults": _PAGE}
        if token:
            kwargs["NextToken"] = token
        resp = ec2.get_transit_gateway_policy_table_entries(**kwargs)
        pages.append(resp["TransitGatewayPolicyTableEntries"])
        token = resp.get("NextToken")
        tokens.append(bool(token))
        if not token:
            break
    assert not token, "paging did not end within 10 pages"

    sizes = [len(p) for p in pages]
    pages_due = math.ceil(len(whole) / _PAGE)
    assert len(pages) == pages_due, (
        f"{len(whole)} entries at MaxResults {_PAGE} came back on {len(pages)} page(s), expected {pages_due}: sizes {sizes!r}"
    )
    assert sizes[:-1] == [_PAGE] * (len(pages) - 1), f"a page before the last held other than {_PAGE}: sizes {sizes!r}"
    assert 0 < sizes[-1] <= _PAGE, f"the last page held {sizes[-1]} entries: sizes {sizes!r}"
    assert tokens == [True] * (len(pages) - 1) + [False], (
        f"NextToken presence by page was {tokens!r}; expected one on every page but the last"
    )
    paged = [e for p in pages for e in p]
    paged_keys = [_key(e) for e in paged]
    assert len(paged_keys) == len(set(paged_keys)), f"an entry appeared on two pages: {paged_keys!r}"
    assert sorted(paged_keys) == sorted(_key(e) for e in whole), (
        f"the pages hold {sorted(paged_keys)!r}; the unpaged read holds {sorted(_key(e) for e in whole)!r}"
    )


def _teardown_entry(ec2, ptb: str, rule: str):
    def undo() -> None:
        try:
            ec2.delete_transit_gateway_policy_table_entry(
                TransitGatewayPolicyTableId=ptb, PolicyRuleNumber=rule
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidTransitGatewayPolicyTableEntry.NotFound":
                raise

    return undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
