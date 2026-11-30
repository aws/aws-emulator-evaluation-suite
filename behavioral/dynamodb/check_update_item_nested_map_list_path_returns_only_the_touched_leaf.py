"""update-item-nested-map-list-path-returns-only-the-touched-leaf."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-nested-map-list-path-returns-only-the-touched-leaf"
GROUP = "update-expression"
SERVICES = ["dynamodb"]


def _make_table(ctx, ddb) -> str:
    name = ctx.unique_name("sim2real-deep-path-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def drop() -> None:
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
        )

    ctx.on_cleanup(drop)
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name


def _order(rowset: list) -> dict:
    return {
        "pk": {"S": "order"},
        "cart": {"M": {"rowset": {"L": rowset}, "label": {"S": "spring"}}},
    }


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Arithmetic on a map > list > map path, gated by a sibling leaf, returns in UPDATED_OLD and
    UPDATED_NEW only that leaf under its parents, and a nested projection reads back the same
    shape while the untouched elements stay as stored; a mismatched sibling leaf refuses it.
    """
    ddb = ctx.client("dynamodb")
    table = _make_table(ctx, ddb)
    key = {"pk": {"S": "order"}}
    first = {"M": {"qty": {"N": "1"}}}
    ddb.put_item(TableName=table, Item=_order([first, {"M": {"qty": {"N": "4"}, "sku": {"S": "k2"}}}]))

    def bump(return_values: str, sku: str = "k2") -> dict:
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="SET cart.rowset[1].qty = cart.rowset[1].qty + :step",
            ConditionExpression="cart.rowset[1].sku = :sku",
            ExpressionAttributeValues={":step": {"N": "1"}, ":sku": {"S": sku}},
            ReturnValues=return_values,
        )["Attributes"]

    def leaf(qty: str) -> dict:
        return {"cart": {"M": {"rowset": {"L": [{"M": {"qty": {"N": qty}}}]}}}}

    old = bump("UPDATED_OLD")
    assert old == leaf("4"), f"UPDATED_OLD must hold only the touched leaf, as 4; got {old!r}"

    try:
        refused = bump("UPDATED_NEW", sku="k7")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"a mismatched sibling sku must refuse the update; got {refused!r}")
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"a mismatched sibling sku must fail the condition: {got!r}"
    )
    held = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert held == _order([first, {"M": {"qty": {"N": "5"}, "sku": {"S": "k2"}}}]), (
        f"the refused update must leave rowset[1].qty at 5: {held!r}"
    )

    new = bump("UPDATED_NEW")
    assert new == leaf("6"), f"UPDATED_NEW must hold only the touched leaf, as 6; got {new!r}"

    projected = ddb.get_item(
        TableName=table, Key=key, ConsistentRead=True,
        ProjectionExpression="cart.rowset[1].qty, cart.label",
    )["Item"]
    want = {"cart": {"M": {"rowset": {"L": [{"M": {"qty": {"N": "6"}}}]}, "label": {"S": "spring"}}}}
    assert projected == want, f"the nested projection must keep only the named leaves: {projected!r}"

    whole = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert whole == _order([first, {"M": {"qty": {"N": "6"}, "sku": {"S": "k2"}}}]), (
        f"only rowset[1].qty may change, from 4 to 6: {whole!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
