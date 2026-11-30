"""update-item-condition-contains-string-operand-substring-versus-set-element."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-contains-string-operand-substring-versus-set-element"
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
    """contains with a String operand is accepted on a String path, where it matches a substring,
    and on a String Set path, where only a whole element matches.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-contains-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"sku": {"S": "lamp-7"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "title": {"S": "desk lamp, brass"}, "colors": {"SS": ["brass", "matte black"]},
              "seen": {"SS": ["init"]}},
    )

    def tag_if(path: str, needle: str, mark: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="ADD seen :m",
            ConditionExpression=f"contains({path}, :needle)",
            ExpressionAttributeValues={":needle": {"S": needle}, ":m": {"SS": [mark]}},
        )

    def seen() -> set:
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
        return set(item["seen"]["SS"])

    # On a String, contains matches an inner substring.
    tag_if("title", "lamp, br", "title-substring")
    assert seen() == {"init", "title-substring"}, f"after a title substring match seen={seen()!r}"

    # On a String Set, contains matches a whole element...
    tag_if("colors", "matte black", "set-element")
    assert seen() == {"init", "title-substring", "set-element"}, (
        f"after a whole-element match on the set seen={seen()!r}"
    )

    # ...and a substring of an element is not membership, so the condition is false.
    got = _refusal(lambda: tag_if("colors", "matte", "set-substring"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"contains of an element substring on a String Set answered {got!r}"
    )
    assert seen() == {"init", "title-substring", "set-element"}, (
        f"a false contains condition still changed seen to {seen()!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
