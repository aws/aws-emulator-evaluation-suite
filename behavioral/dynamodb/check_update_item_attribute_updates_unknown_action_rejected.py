"""update-item-attribute-updates-unknown-action-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-item-attribute-updates-unknown-action-rejected'
GROUP = 'validation'
SERVICES = ['dynamodb']


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {out!r}")


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _note(ddb, table: str) -> dict:
    got = ddb.get_item(TableName=table, Key={"id": {"S": "row-1"}}, ConsistentRead=True)
    assert "Item" in got, f"row-1 vanished from {table}: {got!r}"
    return got["Item"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A legacy AttributeUpdates action outside ADD, PUT and DELETE (an unknown word, or PUT in
    lower case) is refused as an enum violation and writes nothing; the PUT neighbour applies.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-aup-action-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    ddb.put_item(TableName=table, Item={"id": {"S": "row-1"}, "colour": {"S": "teal"}})

    for action in ("REPLACE", "put"):
        got = _refusal(lambda a=action: ddb.update_item(
            TableName=table,
            Key={"id": {"S": "row-1"}},
            AttributeUpdates={"colour": {"Action": a, "Value": {"S": "amber"}}},
        ))
        want = (
            "ValidationException",
            f"1 validation error detected: Value '{action}' at "
            "'attributeUpdates.colour.member.action' failed to satisfy constraint: "
            "Member must satisfy enum value set: [ADD, DELETE, PUT]",
        )
        assert got == want, f"Action {action!r}: expected {want!r}, got {got!r}"
        item = _note(ddb, table)
        assert item.get("colour") == {"S": "teal"}, (
            f"refused Action {action!r} still changed colour: {item.get('colour')!r}"
        )

    ddb.update_item(
        TableName=table,
        Key={"id": {"S": "row-1"}},
        AttributeUpdates={"colour": {"Action": "PUT", "Value": {"S": "amber"}}},
    )
    item = _note(ddb, table)
    assert item == {"id": {"S": "row-1"}, "colour": {"S": "amber"}}, (
        f"Action PUT did not replace colour with 'amber': {item!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
