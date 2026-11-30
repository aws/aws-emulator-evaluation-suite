"""update-item-condition-contains-on-stored-map-attribute-never-matches."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-contains-on-stored-map-attribute-never-matches"
GROUP = "expressions"
SERVICES = ["dynamodb"]

_NOT_MET = ("ConditionalCheckFailedException", "The conditional request failed")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the listed not-found codes count as already gone."""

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
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refusal(call) -> tuple:
    """The (code, message) ``call`` is refused with; a success raises naming the response."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the conditional update was expected to fail but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """contains(path, :v) is false, not an error, when path holds a Map: a key, a value or the
    whole map never match, NOT contains(...) holds, and a List or nested String still matches.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-mapcontains-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"id": {"S": "doc"}}
    settings = {"M": {"theme": {"S": "dark"}}}
    ddb.put_item(
        TableName=table,
        Item={**key, "settings": settings, "labels": {"L": [{"S": "theme"}]}, "mark": {"S": "start"}},
    )

    def guarded(condition: str, value: dict, label: str):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET mark = :label",
            ConditionExpression=condition,
            ExpressionAttributeValues={":v": value, ":label": {"S": label}},
        )

    def mark() -> str:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]["mark"]["S"]

    guarded("contains(labels, :v)", {"S": "theme"}, "list-holds")
    assert mark() == "list-holds", f"contains on a List holding 'theme' did not apply; mark is {mark()!r}"

    for value in ({"S": "theme"}, {"S": "dark"}, settings):
        got = _refusal(lambda v=value: guarded("contains(settings, :v)", v, "map-matched"))
        assert got == _NOT_MET, f"contains(settings, {value!r}) on a stored Map gave {got!r}, expected {_NOT_MET!r}"
        seen = mark()
        assert seen == "list-holds", f"the failed contains(settings, {value!r}) changed mark to {seen!r}"

    guarded("NOT contains(settings, :v)", {"S": "theme"}, "negated-holds")
    assert mark() == "negated-holds", f"NOT contains on a stored Map did not apply; mark is {mark()!r}"

    guarded("contains(settings.theme, :v)", {"S": "ar"}, "nested-string-holds")
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item["mark"] == {"S": "nested-string-holds"}, (
        f"contains on the nested String 'dark' with 'ar' did not apply; mark is {item['mark']!r}"
    )
    assert item["settings"] == settings, f"the Map read back as {item['settings']!r}, expected {settings!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
