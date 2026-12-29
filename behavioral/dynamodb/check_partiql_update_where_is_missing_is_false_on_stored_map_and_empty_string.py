"""partiql-update-where-is-missing-is-false-on-stored-map-and-empty-string."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-update-where-is-missing-is-false-on-stored-map-and-empty-string"
GROUP = "partiql-conditional-writes"
SERVICES = ["dynamodb"]

_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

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
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the statement was expected to fail its condition but returned {out!r}")


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """In a PartiQL UPDATE, IS MISSING is false for a stored empty Map and an empty String, so
    the write fails its condition; on an item lacking both attributes the same statements apply.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-functions.missing.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.update.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pqmis-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )

    holding = {"acct": {"S": "kestrel"}, "prefs": {"M": {}}, "alias": {"S": ""}}
    lacking = {"acct": {"S": "plover"}}
    ddb.put_item(TableName=table, Item=holding)
    ddb.put_item(TableName=table, Item=lacking)

    prefs = {"M": {"tz": {"S": "UTC"}, "digest": {"BOOL": True}}}
    alias = {"S": "shore"}

    def seed(acct: dict, attr: str, value: dict):
        return ddb.execute_statement(
            Statement=(
                f'UPDATE "{table}" SET "{attr}" = ? '
                f'WHERE "acct" = ? AND "{attr}" IS MISSING'
            ),
            Parameters=[value, acct],
        )

    on_map = _refusal(lambda: seed(holding["acct"], "prefs", prefs))
    assert on_map == _FAILED, f"IS MISSING on a stored empty Map answered {on_map!r}"
    on_string = _refusal(lambda: seed(holding["acct"], "alias", alias))
    assert on_string == _FAILED, f"IS MISSING on a stored empty String answered {on_string!r}"
    kept = ddb.get_item(TableName=table, Key={"acct": holding["acct"]}, ConsistentRead=True)["Item"]
    assert kept == holding, f"the failed conditions rewrote the item to {kept!r}"

    seed(lacking["acct"], "prefs", prefs)
    seed(lacking["acct"], "alias", alias)
    seeded = ddb.get_item(TableName=table, Key={"acct": lacking["acct"]},
                          ConsistentRead=True)["Item"]
    expected = {"acct": lacking["acct"], "prefs": prefs, "alias": alias}
    assert seeded == expected, f"the applied statements left {seeded!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
