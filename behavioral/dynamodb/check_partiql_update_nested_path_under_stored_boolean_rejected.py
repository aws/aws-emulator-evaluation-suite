"""partiql-update-nested-path-under-stored-boolean-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-update-nested-path-under-stored-boolean-rejected"
GROUP = "partiql-update-document-paths"
SERVICES = ["dynamodb"]

_BAD_PATH = "The document path provided in the update expression is invalid for update"


def _poll_attempts(ctx) -> int:
    """Waiter attempts at 2 s each that fit the check's remaining time, at least 15."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    return max(15, int((left - 40.0) / 2))


def _refusal(call) -> tuple[str, str]:
    """(code, message) the statement is refused with; an accepted statement fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the statement was expected to be refused but returned {answer!r}")


def _drop_table(ctx, ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": _poll_attempts(ctx)}
    )


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A PartiQL UPDATE that SETs a nested path under an attribute stored as a Boolean is refused
    as an invalid document path and changes nothing; the same nested SET under a Map applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.update.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-pqnpb-")
    ddb.create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ctx, ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": _poll_attempts(ctx)}
    )

    key = {"pk": {"S": "valve-12"}}
    stored = {**key, "engaged": {"BOOL": False}, "settings": {"M": {"zone": {"S": "north"}}}}
    ddb.put_item(TableName=table, Item=stored)

    def set_nested(parent: str):
        return lambda: ddb.execute_statement(
            Statement=f'UPDATE "{table}" SET "{parent}"."since" = ? WHERE "pk" = ?',
            Parameters=[{"N": "42"}, key["pk"]],
        )

    code, message = _refusal(set_nested("engaged"))
    assert (code, message) == ("ValidationException", _BAD_PATH), (
        f"SET engaged.since with engaged stored as a Boolean answered {code!r} {message!r}, "
        f"expected ValidationException {_BAD_PATH!r}"
    )

    after_refusal = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after_refusal == stored, (
        f"the refused statement changed the item to {after_refusal!r}, expected {stored!r}"
    )

    set_nested("settings")()
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    expected = {**key, "engaged": {"BOOL": False},
                "settings": {"M": {"zone": {"S": "north"}, "since": {"N": "42"}}}}
    assert final == expected, (
        f"after SET settings.since under the stored Map a consistent read returned {final!r}, "
        f"expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
