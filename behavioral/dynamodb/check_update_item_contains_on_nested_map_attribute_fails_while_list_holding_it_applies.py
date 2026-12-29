"""update-item-contains-on-nested-map-attribute-fails-while-list-holding-it-applies."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-contains-on-nested-map-attribute-fails-while-list-holding-it-applies"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_CONDITION_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _guarded(undo, *gone_codes: str):
    """Cleanup that runs ``undo``; only the listed codes mean the resource is already gone."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _refusal(call):
    """``(code, message, item returned with the refusal)``; an update that applies raises."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response.get("Item")
    raise AssertionError(f"the conditional update applied, expected a refusal: {out!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """contains() on a nested path holding a Map is accepted but false for the whole map and its key,
    so UpdateItem is refused with ConditionalCheckFailedException and writes nothing, while the same
    map operand against a nested List that holds it satisfies the condition.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-nmap-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_guarded(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    entry = {"M": {"colour": {"S": "teal"}}}
    stored = {
        "id": {"S": "doc-1"},
        "doc": {"M": {"inner": entry, "shelf": {"L": [{"S": "spare"}, entry]}}},
    }
    ddb.put_item(TableName=table, Item=stored)
    key = {"id": {"S": "doc-1"}}
    names = {"#d": "doc", "#in": "inner", "#sh": "shelf", "#t": "tick"}

    def used(path: str) -> dict:
        return {k: v for k, v in names.items() if k in path or k == "#t"}

    def conditional(path: str, operand: dict, tick: str):
        return lambda: ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #t = :tick",
            ConditionExpression=f"contains({path}, :probe)",
            ExpressionAttributeNames=used(path),
            ExpressionAttributeValues={":probe": operand, ":tick": {"S": tick}},
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
        )

    for label, operand in (("the whole map", entry), ("one of its keys", {"S": "colour"}),
                           ("one of its values", {"S": "teal"})):
        code, message, old = _refusal(conditional("#d.#in", operand, label))
        assert (code, message) == _CONDITION_FAILED, (
            f"contains(doc.inner, {label}) on a nested Map: expected {_CONDITION_FAILED!r}, "
            f"got {(code, message)!r}"
        )
        assert old == stored, (
            f"the refusal for {label} returned {old!r} as the old item, expected {stored!r}"
        )

    after_refusals = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after_refusals == stored, (
        f"refused updates still changed the item: read back {after_refusals!r}, expected {stored!r}"
    )

    out = conditional("#d.#sh", entry, "list-holds-map")()
    assert out["ResponseMetadata"]["HTTPStatusCode"] == 200, f"control update answered {out!r}"
    applied = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert applied.get("tick") == {"S": "list-holds-map"}, (
        f"contains(doc.shelf, map) on a List holding that map did not apply: read back {applied!r}"
    )
    assert applied["doc"] == stored["doc"], (
        f"the applied update changed the document it only tested: {applied['doc']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
