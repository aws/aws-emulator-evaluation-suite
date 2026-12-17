"""legacy-attribute-updates-add-scalar-or-set-onto-stored-list-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "legacy-attribute-updates-add-scalar-or-set-onto-stored-list-rejected"
GROUP = "legacy-attribute-updates"
SERVICES = ["dynamodb"]

MISMATCH = ("ValidationException", "Type mismatch for attribute to update")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but it applied: {answer!r}")


def _gone_on_not_found(undo):
    """Cleanup that runs ``undo``; only ResourceNotFoundException means already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Legacy AttributeUpdates ADD of a number or a string set onto a stored list is refused as a
    type mismatch and leaves the item as it was, while ADD of a list onto it appends.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_AttributeValueUpdate.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-lgadd-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "route_id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "route_id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_on_not_found(lambda: _drop_table(ddb, table)))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"route_id": {"S": "r-north-7"}}
    stops = {"L": [{"S": "depot"}, {"N": "14"}]}
    stored = {**key, "stops": stops, "legs": {"N": "2"}}
    ddb.put_item(TableName=table, Item=stored)

    def read():
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    number_onto_list = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key,
        AttributeUpdates={"stops": {"Action": "ADD", "Value": {"N": "1"}}},
    ))
    assert number_onto_list == MISMATCH, (
        f"ADD of a number onto a stored list answered {number_onto_list!r}, expected {MISMATCH!r}"
    )

    set_onto_list = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key,
        AttributeUpdates={
            "legs": {"Action": "ADD", "Value": {"N": "1"}},
            "stops": {"Action": "ADD", "Value": {"SS": ["harbour"]}},
        },
    ))
    assert set_onto_list == MISMATCH, (
        f"ADD of a string set onto a stored list answered {set_onto_list!r}, expected {MISMATCH!r}"
    )

    after_refusals = read()
    assert after_refusals == stored, (
        f"after both refused updates the item is {after_refusals!r}, expected it unchanged: {stored!r}"
    )

    appended = ddb.update_item(
        TableName=table, Key=key,
        AttributeUpdates={
            "legs": {"Action": "ADD", "Value": {"N": "1"}},
            "stops": {"Action": "ADD", "Value": {"L": [{"S": "harbour"}]}},
        },
        ReturnValues="ALL_NEW",
    )["Attributes"]
    expected = {
        **key,
        "stops": {"L": [{"S": "depot"}, {"N": "14"}, {"S": "harbour"}]},
        "legs": {"N": "3"},
    }
    assert appended == expected, f"ADD of a list onto the stored list returned {appended!r}, expected {expected!r}"
    final = read()
    assert final == expected, f"read-back after the list ADD is {final!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
