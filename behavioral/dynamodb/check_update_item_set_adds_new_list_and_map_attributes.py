"""update-item-set-adds-new-list-and-map-attributes."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-set-adds-new-list-and-map-attributes"
GROUP = "update-expressions"
SERVICES = ["dynamodb"]

_SHELF = {"L": [{"S": "anvil"}, {"N": "7"}, {"M": {"grade": {"S": "b"}}}]}
_NOTES = {"M": {"origin": {"S": "north"}, "batches": {"L": [{"N": "1"}, {"N": "2"}]}}}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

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


def _stored(ddb, table: str, key: str):
    return ddb.get_item(
        TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True
    ).get("Item")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UpdateItem SET adds a new List and a new Map attribute to a stored item and to an absent one;
    UPDATED_NEW returns exactly those two, and their nested paths are then readable and writable.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-setlm-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    ddb.put_item(TableName=table, Item={"pk": {"S": "crate"}, "label": {"S": "iron"}})

    added = ddb.update_item(
        TableName=table,
        Key={"pk": {"S": "crate"}},
        UpdateExpression="SET shelf = :shelf, notes = :notes",
        ExpressionAttributeValues={":shelf": _SHELF, ":notes": _NOTES},
        ReturnValues="UPDATED_NEW",
    )
    returned = added.get("Attributes")
    assert returned == {"shelf": _SHELF, "notes": _NOTES}, (
        f"UPDATED_NEW should hold exactly the new shelf list and notes map, got {returned!r}"
    )

    whole = _stored(ddb, table, "crate")
    expected = {"pk": {"S": "crate"}, "label": {"S": "iron"}, "shelf": _SHELF, "notes": _NOTES}
    assert whole == expected, f"the stored item after SET should be {expected!r}, got {whole!r}"

    projected = ddb.get_item(
        TableName=table,
        Key={"pk": {"S": "crate"}},
        ConsistentRead=True,
        ProjectionExpression="shelf[2].grade, notes.batches[1]",
    ).get("Item")
    want = {
        "shelf": {"L": [{"M": {"grade": {"S": "b"}}}]},
        "notes": {"M": {"batches": {"L": [{"N": "2"}]}}},
    }
    assert projected == want, f"nested paths into the new attributes should project {want!r}, got {projected!r}"

    nested = ddb.update_item(
        TableName=table,
        Key={"pk": {"S": "crate"}},
        UpdateExpression="SET notes.batches[2] = :three, shelf[2].grade = :a",
        ExpressionAttributeValues={":three": {"N": "3"}, ":a": {"S": "a"}},
        ReturnValues="UPDATED_NEW",
    ).get("Attributes")
    want_nested = {
        "notes": {"M": {"batches": {"L": [{"N": "3"}]}}},
        "shelf": {"L": [{"M": {"grade": {"S": "a"}}}]},
    }
    assert nested == want_nested, (
        f"UPDATED_NEW for the nested writes should hold only the touched leaves {want_nested!r}, "
        f"got {nested!r}"
    )
    after_nested = _stored(ddb, table, "crate")
    assert after_nested["notes"] == {
        "M": {"origin": {"S": "north"}, "batches": {"L": [{"N": "1"}, {"N": "2"}, {"N": "3"}]}}
    }, f"notes after the nested append should end in batches [1, 2, 3], got {after_nested['notes']!r}"
    assert after_nested["shelf"] == {
        "L": [{"S": "anvil"}, {"N": "7"}, {"M": {"grade": {"S": "a"}}}]
    }, f"shelf after the nested write should carry grade 'a', got {after_nested['shelf']!r}"

    assert _stored(ddb, table, "bin") is None, "the key 'bin' must not exist before the upsert"
    upserted = ddb.update_item(
        TableName=table,
        Key={"pk": {"S": "bin"}},
        UpdateExpression="SET shelf = :shelf, notes = :notes",
        ExpressionAttributeValues={":shelf": _SHELF, ":notes": _NOTES},
        ReturnValues="ALL_NEW",
    ).get("Attributes")
    want_bin = {"pk": {"S": "bin"}, "shelf": _SHELF, "notes": _NOTES}
    assert upserted == want_bin, f"SET on an absent key should create {want_bin!r}, got {upserted!r}"
    stored_bin = _stored(ddb, table, "bin")
    assert stored_bin == want_bin, f"GetItem of the upserted key should read {want_bin!r}, got {stored_bin!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
