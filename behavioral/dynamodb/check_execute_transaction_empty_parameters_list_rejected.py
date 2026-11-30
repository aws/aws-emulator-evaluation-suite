"""execute-transaction-empty-parameters-list-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-transaction-empty-parameters-list-rejected"
GROUP = "partiql"
SERVICES = ["dynamodb"]


def _refused(call):
    """``(code, message)`` of the refusal ``call`` raises; acceptance fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a successful reply {reply!r}")


def _on_missing(undo, *missing):
    """Run ``undo``; only the named not-found codes are swallowed."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _remove_table(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _stored(ddb, table: str, sku: str):
    return ddb.get_item(TableName=table, Key={"sku": {"S": sku}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ExecuteTransaction refuses a statement whose Parameters list is present but empty, and the
    whole transaction writes nothing; the same statement with one parameter commits.
    """
    ddb = ctx.client("dynamodb")
    unvalidated = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-pqtx-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_on_missing(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    literal = f"INSERT INTO \"{table}\" VALUE {{'sku': 'lamp', 'qty': 1}}"
    placeholder = f"INSERT INTO \"{table}\" VALUE {{'sku': 'desk', 'qty': ?}}"

    got = _refused(
        lambda: unvalidated.execute_transaction(
            TransactStatements=[
                {"Statement": literal},
                {"Statement": placeholder, "Parameters": []},
            ]
        )
    )
    want = (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'transactStatements.2.member.parameters' "
        "failed to satisfy constraint: Member must have length greater than or equal to 1",
    )
    assert got == want, f"an empty Parameters list answered {got!r}, expected {want!r}"

    leaked = {sku: _stored(ddb, table, sku) for sku in ("lamp", "desk")}
    assert leaked == {"lamp": None, "desk": None}, (
        f"the refused transaction left items behind: {leaked!r}"
    )

    ddb.execute_transaction(
        TransactStatements=[
            {"Statement": literal},
            {"Statement": placeholder, "Parameters": [{"N": "4"}]},
        ]
    )

    rows = {sku: _stored(ddb, table, sku) for sku in ("lamp", "desk")}
    want_rows = {
        "lamp": {"sku": {"S": "lamp"}, "qty": {"N": "1"}},
        "desk": {"sku": {"S": "desk"}, "qty": {"N": "4"}},
    }
    assert rows == want_rows, f"after the one-parameter commit the table holds {rows!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
