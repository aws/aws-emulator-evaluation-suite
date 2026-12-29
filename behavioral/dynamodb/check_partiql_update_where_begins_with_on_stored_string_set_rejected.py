"""partiql-update-where-begins-with-on-stored-string-set-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-update-where-begins-with-on-stored-string-set-rejected"
GROUP = "partiql-conditions"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; anything but the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that returns fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the statement was expected to be refused but returned {out!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """In a PartiQL UPDATE, begins_with on a stored String Set is false even when every member has
    the prefix, so the write is refused; contains() of one member on the same set lets it through.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-functions.beginswith.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-functions.contains.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pqbwss-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "ticket", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "ticket", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: ddb.delete_table(TableName=t),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"ticket": {"S": "T-4410"}}
    labels = ["ops-db", "ops-net"]
    ddb.put_item(TableName=table, Item={**key, "labels": {"SS": labels},
                                        "state": {"S": "open"}})

    def close_where(predicate: str, operand: str):
        return ddb.execute_statement(
            Statement=f'UPDATE "{table}" SET "state" = \'closed\' '
                      f'WHERE ticket = ? AND {predicate}',
            Parameters=[key["ticket"], {"S": operand}],
        )

    def state() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]["state"]

    got = _refused(lambda: close_where("begins_with(labels, ?)", "ops-"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"begins_with on a String Set whose members all start with 'ops-' answered {got!r}"
    )
    held = state()
    assert held == {"S": "open"}, f"the refused UPDATE moved state to {held!r}"

    close_where("contains(labels, ?)", "ops-net")
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item["state"] == {"S": "closed"}, (
        f"contains of a member held but state is {item['state']!r}"
    )
    assert sorted(item["labels"]["SS"]) == labels, (
        f"the String Set changed to {sorted(item['labels']['SS'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
