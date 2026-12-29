"""update-item-attribute-not-exists-guards-string-set-creation-once."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-not-exists-guards-string-set-creation-once"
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


def _refused(call) -> ClientError:
    """The ClientError ``call`` raises; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the update was expected to be refused but was applied: {reply!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """attribute_not_exists on a String Set holds on a missing item, so ADD creates item and set;
    once the set exists it is false and returns the held set, while attribute_exists then holds.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-nxss-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=table: _drop_table(ddb, n), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "palette"}}

    def add_colours(condition: str, colours: list[str], **extra):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="ADD colours :c",
            ConditionExpression=condition,
            ExpressionAttributeValues={":c": {"SS": colours}},
            **extra,
        )

    created = add_colours("attribute_not_exists(colours)", ["red", "blue"], ReturnValues="ALL_NEW")
    assert sorted(created["Attributes"]["colours"]["SS"]) == ["blue", "red"], (
        f"the guarded ADD on a missing item returned {created['Attributes']!r}"
    )
    assert set(created["Attributes"]) == {"pk", "colours"}, (
        f"the created item holds {sorted(created['Attributes'])!r}, expected pk and colours only"
    )

    exc = _refused(lambda: add_colours(
        "attribute_not_exists(colours)", ["green"], ReturnValuesOnConditionCheckFailure="ALL_OLD"
    ))
    err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert err == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_not_exists on a held String Set answered {err!r}"
    )
    held = exc.response.get("Item")
    assert held is not None and sorted(held["colours"]["SS"]) == ["blue", "red"], (
        f"the failed condition returned {held!r} as the item, expected the held set"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert sorted(stored["colours"]["SS"]) == ["blue", "red"], (
        f"a failed condition still changed the set: {stored['colours']!r}"
    )

    merged = add_colours("attribute_exists(colours)", ["green"], ReturnValues="UPDATED_NEW")
    assert sorted(merged["Attributes"]["colours"]["SS"]) == ["blue", "green", "red"], (
        f"attribute_exists on the held set did not let ADD merge: {merged['Attributes']!r}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert sorted(final["colours"]["SS"]) == ["blue", "green", "red"], (
        f"final colours {final['colours']!r}, expected blue, green and red"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
