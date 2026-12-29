"""update-item-begins-with-on-list-path-is-false-and-list-prefix-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-begins-with-on-list-path-is-false-and-list-prefix-rejected"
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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """begins_with on a List path is a false condition, not an error, so its NOT form applies;
    a List prefix operand is refused with ValidationException, and the element path matches.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwlist-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=table: _drop_table(ddb, n), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "shelf"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "labels": {"L": [{"S": "alpha"}, {"S": "beta"}]}, "bumps": {"N": "0"}},
    )

    def bump(condition: str, values: dict):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET bumps = bumps + :one",
            ConditionExpression=condition,
            ExpressionAttributeValues={":one": {"N": "1"}, **values},
            ReturnValues="UPDATED_NEW",
        )

    def bumps() -> str:
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
        return item["bumps"]["N"]

    prefix = {":pre": {"S": "al"}}

    got = _refusal(lambda: bump("begins_with(labels, :pre)", prefix))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"begins_with on a List path answered {got!r}, expected a failed condition"
    )
    after_false = bumps()
    assert after_false == "0", f"a failed begins_with still changed the item: bumps={after_false!r}"

    negated = bump("NOT begins_with(labels, :pre)", prefix)
    assert negated["Attributes"]["bumps"] == {"N": "1"}, (
        f"NOT begins_with on a List path did not apply once: {negated['Attributes']!r}"
    )

    list_prefix = {":pre": {"L": [{"S": "al"}]}}
    got = _refusal(lambda: bump("begins_with(labels, :pre)", list_prefix))
    want = (
        "ValidationException",
        "1 validation error detected: Invalid ConditionExpression: Incorrect operand type for "
        "operator or function; operator or function: begins_with, operand type: L",
    )
    assert got == want, f"a List prefix operand answered {got!r}, expected {want!r}"
    after_invalid = bumps()
    assert after_invalid == "1", f"a refused expression still changed the item: bumps={after_invalid!r}"

    element = bump("begins_with(labels[0], :pre)", prefix)
    assert element["Attributes"]["bumps"] == {"N": "2"}, (
        f"begins_with on the list's first String element did not apply: {element['Attributes']!r}"
    )
    second = _refusal(lambda: bump("begins_with(labels[1], :pre)", prefix))
    assert second == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"begins_with on an element without the prefix answered {second!r}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final["bumps"] == {"N": "2"}, f"final bumps {final['bumps']!r}, expected exactly 2"
    assert final["labels"] == {"L": [{"S": "alpha"}, {"S": "beta"}]}, (
        f"the list the conditions read changed: {final['labels']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
