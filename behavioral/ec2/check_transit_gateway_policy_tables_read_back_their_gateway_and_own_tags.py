"""transit-gateway-policy-tables-read-back-their-gateway-and-own-tags."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-policy-tables-read-back-their-gateway-and-own-tags"
GROUP = "transit-gateway"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _tables(ec2, **kwargs) -> list[dict]:
    out: list[dict] = []
    token = None
    while True:
        page = ec2.describe_transit_gateway_policy_tables(**kwargs, **({"NextToken": token} if token else {}))
        out.extend(page["TransitGatewayPolicyTables"])
        token = page.get("NextToken")
        if not token:
            return out


def _gone_or_deleted(ec2, table_id: str) -> bool:
    try:
        rows = ec2.describe_transit_gateway_policy_tables(TransitGatewayPolicyTableIds=[table_id])[
            "TransitGatewayPolicyTables"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidTransitGatewayPolicyTableId.NotFound":
            return True
        raise
    return all(r["State"] == "deleted" for r in rows)


def _delete_table(ec2, table_id: str, budget_s: float = 120.0) -> None:
    """Delete the policy table and wait until it no longer holds its gateway."""
    _teardown(
        lambda: ec2.delete_transit_gateway_policy_table(TransitGatewayPolicyTableId=table_id),
        "InvalidTransitGatewayPolicyTableId.NotFound",
    )()
    _poll(lambda: _gone_or_deleted(ec2, table_id), bool, "policy table deletion", budget_s)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeTransitGatewayPolicyTables returns each policy table bound to the transit gateway it
    was created on, carrying only its own creation tags, and the gateway filter lists both tables."""
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-tgwpt-")

    tgw = ec2.create_transit_gateway(
        Description=f"{label} gateway",
        TagSpecifications=[{
            "ResourceType": "transit-gateway",
            "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}],
        }],
    )["TransitGateway"]
    tgw_id = tgw["TransitGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_transit_gateway(TransitGatewayId=tgw_id),
                             "InvalidTransitGatewayID.NotFound"))
    assert re.fullmatch(r"tgw-[0-9a-f]+", tgw_id), (
        f"CreateTransitGateway returned an id not of the form tgw-<hex>: {tgw_id!r}"
    )

    left = ctx.time_left()
    budget = 600.0 if left is None else max(5.0, min(600.0, left - 300.0))
    _poll(
        lambda: ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"][0]["State"],
        lambda s: s == "available",
        "transit gateway 'available'",
        budget,
    )

    made: dict[str, set[tuple[str, str]]] = {}
    for role in ("blue", "green"):
        tag_set = {("sim2real", CHECK), ("Name", f"{label}-{role}"), ("role", role)}
        table = ec2.create_transit_gateway_policy_table(
            TransitGatewayId=tgw_id,
            TagSpecifications=[{
                "ResourceType": "transit-gateway-policy-table",
                "Tags": [{"Key": k, "Value": v} for k, v in sorted(tag_set)],
            }],
        )["TransitGatewayPolicyTable"]
        table_id = table["TransitGatewayPolicyTableId"]
        ctx.on_cleanup(lambda t=table_id: _delete_table(ec2, t))
        assert re.fullmatch(r"tgw-ptb-[0-9a-f]+", table_id), (
            f"CreateTransitGatewayPolicyTable returned an id not of the form tgw-ptb-<hex>: {table_id!r}"
        )
        assert table_id not in made, "CreateTransitGatewayPolicyTable returned the same id for two tables"
        made[table_id] = tag_set

    ids = sorted(made)
    rows = _poll(
        lambda: _tables(ec2, TransitGatewayPolicyTableIds=ids),
        lambda rs: len(rs) == 2 and all(r["State"] == "available" for r in rs),
        "both policy tables 'available'",
        180.0,
    )
    for row in rows:
        tid = row["TransitGatewayPolicyTableId"]
        assert tid in made, "a read by id returned a policy table that was not asked for"
        assert row.get("TransitGatewayId") == tgw_id, (
            f"policy table reads TransitGatewayId of shape {str(row.get('TransitGatewayId'))[:4]!r}, "
            f"not the gateway it was created on"
        )
        got_tags = {(t["Key"], t["Value"]) for t in row.get("Tags", [])}
        want_role = dict(made[tid])["role"]
        assert got_tags == made[tid], (
            f"the {want_role} policy table read back tags {sorted(got_tags)!r}, created with {sorted(made[tid])!r}"
        )
        assert row.get("CreationTime") is not None, f"the {want_role} policy table reads no CreationTime"

    by_gateway = _poll(
        lambda: _tables(ec2, Filters=[{"Name": "transit-gateway-id", "Values": [tgw_id]}]),
        lambda rs: {r["TransitGatewayPolicyTableId"] for r in rs} == set(made),
        "the transit-gateway-id filter listing both tables",
        60.0,
    )
    assert {r["TransitGatewayId"] for r in by_gateway} == {tgw_id}, (
        f"the transit-gateway-id filter listed {len(by_gateway)} table(s) not all on that gateway"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
