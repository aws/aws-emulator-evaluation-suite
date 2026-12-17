"""partiql-update-where-contains-string-set-substring-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-update-where-contains-string-set-substring-rejected"
GROUP = "partiql-write-conditions"
SERVICES = ["dynamodb"]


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


def _remove(ddb, table: str) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _refused(fn) -> dict:
    """The error response ``fn`` raises; an applied statement fails the check, quoting it."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the statement applied although its WHERE should be false: {out!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """In a PartiQL UPDATE's WHERE, contains on a string set matches a whole member only: a
    member's prefix fails the write condition with the item unchanged, the full member applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-functions.contains.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.update.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pqlss-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _remove(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )

    key = {"pk": {"S": "kite-12"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "hues": {"SS": ["crimson", "teal"]}, "picked": {"S": "none"}},
    )

    def pick_if(needle: str, mark: str, **extra):
        return ddb.execute_statement(
            Statement=(
                f'UPDATE "{table}" SET "picked" = ? '
                'WHERE "pk" = ? AND contains("hues", ?)'
            ),
            Parameters=[{"S": mark}, key["pk"], {"S": needle}],
            **extra,
        )

    # Positive control: a whole member satisfies contains on the set.
    pick_if("crimson", "whole-member")
    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored.get("picked") == {"S": "whole-member"}, (
        f"contains(hues, 'crimson') did not apply the UPDATE; picked is {stored.get('picked')!r}"
    )

    refused = _refused(
        lambda: pick_if("crim", "prefix", ReturnValuesOnConditionCheckFailure="ALL_OLD")
    )
    err = refused["Error"]
    got = (err.get("Code"), err.get("Message"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"contains(hues, 'crim') on a string set answered {got!r}"
    )
    old = refused.get("Item") or {}
    assert old.get("picked") == {"S": "whole-member"}, (
        f"the failed condition reported old picked {old.get('picked')!r}, expected 'whole-member'"
    )

    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after.get("picked") == {"S": "whole-member"}, (
        f"a member prefix still changed picked to {after.get('picked')!r}"
    )
    assert set(after["hues"]["SS"]) == {"crimson", "teal"}, (
        f"hues reads {after['hues']!r} after the refused UPDATE, expected crimson and teal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
