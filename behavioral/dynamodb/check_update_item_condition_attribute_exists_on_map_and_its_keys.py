"""update-item-condition-attribute-exists-on-map-and-its-keys."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-attribute-exists-on-map-and-its-keys"
GROUP = "condition-expression-grammar"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_exists is accepted on a Map attribute, an empty Map included, and on a nested
    map key, where it is true for a present key and false for an absent one.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-existsmap-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "user", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "user", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"user": {"S": "u-42"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "prefs": {"M": {"theme": {"S": "dark"}}}, "extras": {"M": {}},
              "version": {"N": "1"}},
    )

    def bump_if(cond: str, names: dict):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET version = version + :one",
            ConditionExpression=cond,
            ExpressionAttributeNames=names,
            ExpressionAttributeValues={":one": {"N": "1"}},
        )

    def version() -> str:
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
        return item["version"]["N"]

    bump_if("attribute_exists(#p)", {"#p": "prefs"})
    assert version() == "2", f"attribute_exists on a Map left version {version()!r}, expected '2'"

    bump_if("attribute_exists(#e)", {"#e": "extras"})
    assert version() == "3", (
        f"attribute_exists on an empty Map left version {version()!r}, expected '3'"
    )

    bump_if("attribute_exists(#p.#t)", {"#p": "prefs", "#t": "theme"})
    assert version() == "4", (
        f"attribute_exists on a present map key left version {version()!r}, expected '4'"
    )

    got = _refusal(lambda: bump_if("attribute_exists(#p.#l)", {"#p": "prefs", "#l": "lang"}))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_exists on an absent map key answered {got!r}"
    )
    assert version() == "4", f"a false attribute_exists still moved version to {version()!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
