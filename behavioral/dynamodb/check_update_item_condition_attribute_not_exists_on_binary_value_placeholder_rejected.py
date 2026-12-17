"""update-item-condition-attribute-not-exists-on-binary-value-placeholder-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-attribute-not-exists-on-binary-value-placeholder-rejected"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_NEEDS_PATH = (
    "ValidationException",
    "1 validation error detected: Invalid ConditionExpression: Operator or function requires a "
    "document path; operator or function: attribute_not_exists",
)
_FALSE = ("ConditionalCheckFailedException", "The conditional request failed")


def _teardown(undo, *not_found: str):
    """Run ``undo`` at cleanup; a failure other than the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _error(call) -> tuple:
    """Code and message ``call`` is refused with; a call that succeeds raises."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but returned {out!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_not_exists takes a document path: a Binary value placeholder is refused as invalid,
    while on a path holding Binary it is accepted, false while stored and true once removed.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-anexb-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"doc": {"S": "scan-0031"}}
    blob = b"\x89PNG\x00\xfe"
    held = {**key, "thumb": {"B": blob}}
    ddb.put_item(TableName=table, Item=held)

    def claim(condition: str, **extra):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET claimed_by = :who",
            ConditionExpression=condition, ReturnValues="ALL_NEW", **extra,
        )

    def item() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    literal = _error(lambda: claim(
        "attribute_not_exists(:raw)",
        ExpressionAttributeValues={":raw": {"B": blob}, ":who": {"S": "worker-a"}},
    ))
    assert literal == _NEEDS_PATH, f"attribute_not_exists on a Binary value answered {literal!r}"
    assert item() == held, f"the refused update left the item as {item()!r}, expected {held!r}"

    on_path = _error(lambda: claim(
        "attribute_not_exists(#t)", ExpressionAttributeNames={"#t": "thumb"},
        ExpressionAttributeValues={":who": {"S": "worker-a"}},
    ))
    assert on_path == _FALSE, f"attribute_not_exists on the stored Binary path answered {on_path!r}"

    ddb.update_item(TableName=table, Key=key, UpdateExpression="REMOVE thumb")
    applied = claim(
        "attribute_not_exists(#t)", ExpressionAttributeNames={"#t": "thumb"},
        ExpressionAttributeValues={":who": {"S": "worker-a"}},
    )
    assert applied["Attributes"] == {**key, "claimed_by": {"S": "worker-a"}}, (
        f"with the Binary removed the path form returned {applied.get('Attributes')!r}"
    )
    final = item()
    assert final == {**key, "claimed_by": {"S": "worker-a"}}, f"the item finally read back as {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
