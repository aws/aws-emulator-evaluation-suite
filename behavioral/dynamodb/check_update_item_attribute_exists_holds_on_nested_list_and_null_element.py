"""update-item-attribute-exists-holds-on-nested-list-and-null-element."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-exists-holds-on-nested-list-and-null-element"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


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


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but was applied: {reply!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """attribute_exists holds on a List inside a Map and on a NULL list element, so each guarded
    update applies; past the list's end or on an absent map key it is false and writes nothing.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-exlist-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=table: _drop_table(ddb, n), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "trip"}}
    legs = {"L": [{"NULL": True}, {"S": "ship"}]}
    ddb.put_item(
        TableName=table,
        Item={**key, "itin": {"M": {"legs": legs}}, "hits": {"N": "0"}},
    )

    def hit(condition: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET hits = hits + :one",
            ConditionExpression=condition,
            ExpressionAttributeValues={":one": {"N": "1"}},
            ReturnValues="UPDATED_NEW",
        )

    applied = [hit(c)["Attributes"]["hits"]["N"] for c in (
        "attribute_exists(itin.legs)",
        "attribute_exists(itin.legs[0])",
        "attribute_exists(itin.legs[1])",
    )]
    assert applied == ["1", "2", "3"], (
        f"attribute_exists on the nested list, its NULL and its String element gave {applied!r}"
    )

    for condition in ("attribute_exists(itin.legs[2])", "attribute_exists(itin.memo)"):
        got = _refusal(lambda c=condition: hit(c))
        assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
            f"{condition} on an absent path answered {got!r}"
        )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final["hits"] == {"N": "3"}, f"final hits {final['hits']!r}, expected exactly 3"
    assert final["itin"] == {"M": {"legs": legs}}, (
        f"the map the conditions read changed: {final['itin']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
