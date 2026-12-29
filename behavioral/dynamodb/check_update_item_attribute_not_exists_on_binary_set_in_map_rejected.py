"""update-item-attribute-not-exists-on-binary-set-in-map-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-not-exists-on-binary-set-in-map-rejected"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_FIRST = {b"\x00\x01", b"\xfe\xff"}
_SECOND = {b"\x7f"}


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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """attribute_not_exists on a Binary Set held inside a Map is false, so a second guarded SET is
    refused and hands back the held bytes; on a sibling key that is absent the same guard applies.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-nxbs-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=table: _drop_table(ddb, n), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "locker"}}
    ddb.put_item(TableName=table, Item={**key, "safe": {"M": {}}})

    def place(slot: str, blobs: set[bytes], **extra):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression=f"SET safe.{slot} = :b",
            ConditionExpression=f"attribute_not_exists(safe.{slot})",
            ExpressionAttributeValues={":b": {"BS": sorted(blobs)}},
            **extra,
        )

    first = place("seals", _FIRST, ReturnValues="UPDATED_NEW")
    placed = set(first["Attributes"]["safe"]["M"]["seals"]["BS"])
    assert placed == _FIRST, f"the guarded SET into an empty map stored {placed!r}"

    exc = _refused(lambda: place("seals", _SECOND, ReturnValuesOnConditionCheckFailure="ALL_OLD"))
    err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert err == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_not_exists on a held Binary Set in a map answered {err!r}"
    )
    held = exc.response.get("Item")
    assert held is not None and set(held["safe"]["M"]["seals"]["BS"]) == _FIRST, (
        f"the failed condition returned {held!r} as the item, expected the held Binary Set"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]["safe"]["M"]
    assert set(stored) == {"seals"} and set(stored["seals"]["BS"]) == _FIRST, (
        f"a refused update still changed the map: {stored!r}"
    )

    place("spare", _SECOND)
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]["safe"]["M"]
    assert set(final) == {"seals", "spare"}, f"the map holds {sorted(final)!r}, expected two keys"
    assert set(final["seals"]["BS"]) == _FIRST and set(final["spare"]["BS"]) == _SECOND, (
        f"the Binary Sets read back as {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
