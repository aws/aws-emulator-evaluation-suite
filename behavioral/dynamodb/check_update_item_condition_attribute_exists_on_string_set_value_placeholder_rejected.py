"""update-item-condition-attribute-exists-on-string-set-value-placeholder-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-attribute-exists-on-string-set-value-placeholder-rejected"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_PATH_REQUIRED = (
    "ValidationException",
    "1 validation error detected: Invalid ConditionExpression: Operator or function requires a "
    "document path; operator or function: attribute_exists",
)


def _teardown(undo, *not_found: str):
    """Cleanup for ``undo``: returns on the listed not-found codes, raises on anything else."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _rejection(call) -> tuple:
    """The (code, message) ``call`` fails with; if it succeeds this raises with its response."""
    try:
        response = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the update returned {response!r}")


def _sorted_sets(item: dict) -> dict:
    """The item with String Set members sorted, since set order is not part of the answer."""
    return {k: ({"SS": sorted(v["SS"])} if "SS" in v else v) for k, v in item.items()}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_exists needs a document path, so a String Set value placeholder is refused and the
    item stays put, while the same function on a path holding that String Set holds and applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-aexss-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "team", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "team", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _retire(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"team": {"S": "platform"}}
    roster = {"SS": ["kai", "noor", "ravi"]}
    start = {**key, "roster": roster, "revision": {"N": "1"}}
    ddb.put_item(TableName=table, Item=start)

    def current() -> dict:
        return _sorted_sets(ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"])

    refused = _rejection(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET revision = revision + :step",
        ConditionExpression="attribute_exists(:members)",
        ExpressionAttributeValues={":members": roster, ":step": {"N": "1"}},
    ))
    assert refused == _PATH_REQUIRED, f"attribute_exists on a String Set value answered {refused!r}"
    unchanged = current()
    assert unchanged == _sorted_sets(start), f"the refused update left the item as {unchanged!r}"

    applied = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET revision = revision + :step",
        ConditionExpression="attribute_exists(#r)", ExpressionAttributeNames={"#r": "roster"},
        ExpressionAttributeValues={":step": {"N": "1"}}, ReturnValues="UPDATED_NEW",
    )
    assert applied["Attributes"] == {"revision": {"N": "2"}}, (
        f"attribute_exists on the stored String Set path returned {applied.get('Attributes')!r}"
    )
    final = current()
    assert final == _sorted_sets({**start, "revision": {"N": "2"}}), (
        f"after the path form applied the item read back as {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
