"""delete-table-arn-over-1024-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-table-arn-over-1024-chars-rejected"
GROUP = "tables"
SERVICES = ["dynamodb"]

_MAX_TABLE_ARG = 1024
_VALUE_HEAD = "1 validation error detected: Value '"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the delete was accepted: {answer!r}")


def _drop_table(ddb, table):
    """Delete ``table`` and wait until it is gone; a table already gone is fine."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _padded_arn(prefix: str, length: int) -> str:
    """A table ARN under ``prefix`` whose table segment pads it to exactly ``length`` characters."""
    arn = prefix + "t" * (length - len(prefix))
    assert len(arn) == length, f"built an ARN of {len(arn)} characters, wanted {length}"
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteTable's TableName takes at most 1024 characters: a 1025-character ARN fails that bound,
    a 1024-character one passes it and fails the 255-character table-name rule, and a real ARN deletes.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-delarn-")
    created = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    table_arn = created["TableDescription"]["TableArn"]
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    prefix = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/"
    over = _padded_arn(prefix, _MAX_TABLE_ARG + 1)
    code, message = _refusal(lambda: ddb.delete_table(TableName=over))
    assert code == "ValidationException", f"a 1025-character TableName gave {code!r}"
    assert message.startswith(_VALUE_HEAD), f"a 1025-character TableName gave {message[:80]!r}"
    assert message.endswith(
        "' at 'tableName' failed to satisfy constraint:"
        f" Member must have length less than or equal to {_MAX_TABLE_ARG}"
    ), f"a 1025-character TableName gave the message ending {message[-160:]!r}"

    at_limit = _padded_arn(prefix, _MAX_TABLE_ARG)
    code, message = _refusal(lambda: ddb.delete_table(TableName=at_limit))
    assert code == "ValidationException", f"a 1024-character TableName gave {code!r}"
    assert message.startswith(_VALUE_HEAD), f"a 1024-character TableName gave {message[:80]!r}"
    assert message.endswith(
        "' at 'tableName' failed to satisfy constraint:"
        " Table name of ARN must have length less than or equal to 255"
    ), f"a 1024-character TableName gave the message ending {message[-160:]!r}"

    status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
    assert status == "ACTIVE", f"after two refused deletes the table is {status!r}, not ACTIVE"

    gone = ddb.delete_table(TableName=table_arn)["TableDescription"]
    assert gone["TableName"] == table, f"deleting by ARN described table {gone['TableName']!r}"
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    code, message = _refusal(lambda: ddb.describe_table(TableName=table))
    assert code == "ResourceNotFoundException", f"reading the deleted table gave {code!r}"
    assert message.startswith("Requested resource not found: Table: "), (
        f"reading the deleted table gave the message {message!r}"
    )
    assert message.endswith(" not found"), f"reading the deleted table gave {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
