"""partiql-update-where-attribute-type-number-set-gates-the-write."""
from __future__ import annotations

from decimal import Decimal

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-update-where-attribute-type-number-set-gates-the-write"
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


def _numbers(ns: list) -> set:
    return {Decimal(v) for v in ns}


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PartiQL UPDATE whose WHERE adds attribute_type(path, 'NS') applies on a number-set
    attribute, and the same statement with 'N' is a failed write condition that changes nothing.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-functions.attribute_type.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.update.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pqlns-")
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

    key = {"pk": {"S": "gauge-3"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "samples": {"NS": ["4", "0.25", "-9"]}, "label": {"S": "unchecked"}},
    )

    def relabel(type_code: str, label: str, **extra):
        return ddb.execute_statement(
            Statement=(
                f'UPDATE "{table}" SET "label" = ? '
                f"WHERE \"pk\" = ? AND attribute_type(\"samples\", '{type_code}') "
                "RETURNING ALL NEW *"
            ),
            Parameters=[{"S": label}, key["pk"]],
            **extra,
        )

    applied = relabel("NS", "number-set")["Items"]
    assert len(applied) == 1, f"RETURNING ALL NEW * gave {applied!r}, expected one item"
    assert applied[0].get("label") == {"S": "number-set"}, (
        f"the NS-guarded UPDATE returned label {applied[0].get('label')!r}, expected 'number-set'"
    )
    assert _numbers(applied[0]["samples"]["NS"]) == {Decimal("4"), Decimal("0.25"), Decimal("-9")}, (
        f"the guarded UPDATE returned samples {applied[0]['samples']!r}, expected the set unchanged"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored.get("label") == {"S": "number-set"}, (
        f"after the NS-guarded UPDATE the item reads label {stored.get('label')!r}"
    )

    refused = _refused(lambda: relabel("N", "scalar", ReturnValuesOnConditionCheckFailure="ALL_OLD"))
    err = refused["Error"]
    got = (err.get("Code"), err.get("Message"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_type(samples, 'N') on a number set answered {got!r}"
    )
    old = refused.get("Item") or {}
    assert old.get("label") == {"S": "number-set"}, (
        f"the failed condition reported old label {old.get('label')!r}, expected 'number-set'"
    )

    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after.get("label") == {"S": "number-set"}, (
        f"a false attribute_type condition still changed label to {after.get('label')!r}"
    )
    assert _numbers(after["samples"]["NS"]) == {Decimal("4"), Decimal("0.25"), Decimal("-9")}, (
        f"samples reads {after['samples']!r} after the refused UPDATE, expected it unchanged"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
