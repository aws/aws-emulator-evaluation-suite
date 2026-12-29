"""partiql-update-where-attribute-type-binary-and-binary-set-gate-the-write."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-update-where-attribute-type-binary-and-binary-set-gate-the-write"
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
    """A PartiQL UPDATE guarded by attribute_type applies for 'B' on a Binary and 'BS' on a
    Binary Set, while 'BS' on the Binary and 'B' on the set fail the write and change nothing.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-functions.attribute_type.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.update.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pqbin-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "slot", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "slot", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )

    slot = {"S": "frame-07"}
    thumb = b"\x89PNG\r\n"
    tiles = [b"\x01\x02", b"\x03", b"\xfe\xff"]
    ddb.put_item(
        TableName=table,
        Item={"slot": slot, "thumb": {"B": thumb}, "tiles": {"BS": tiles},
              "stage": {"S": "raw"}},
    )

    def restage(path: str, type_name: str, stage: str):
        return ddb.execute_statement(
            Statement=(
                f'UPDATE "{table}" SET "stage" = ? '
                f"WHERE \"slot\" = ? AND attribute_type(\"{path}\", '{type_name}') "
                "RETURNING MODIFIED NEW *"
            ),
            Parameters=[{"S": stage}, slot],
        )

    on_binary = restage("thumb", "B", "binary-ok")["Items"]
    assert on_binary == [{"stage": {"S": "binary-ok"}}], (
        f"attribute_type(thumb, 'B') on a Binary returned {on_binary!r}"
    )
    on_set = restage("tiles", "BS", "set-ok")["Items"]
    assert on_set == [{"stage": {"S": "set-ok"}}], (
        f"attribute_type(tiles, 'BS') on a Binary Set returned {on_set!r}"
    )

    binary_as_set = _refusal(lambda: restage("thumb", "BS", "wrong-set"))
    assert binary_as_set == _FAILED, (
        f"attribute_type(thumb, 'BS') on a Binary answered {binary_as_set!r}"
    )
    set_as_binary = _refusal(lambda: restage("tiles", "B", "wrong-binary"))
    assert set_as_binary == _FAILED, (
        f"attribute_type(tiles, 'B') on a Binary Set answered {set_as_binary!r}"
    )

    item = ddb.get_item(TableName=table, Key={"slot": slot}, ConsistentRead=True)["Item"]
    assert item["stage"] == {"S": "set-ok"}, (
        f"after two failed conditions the stage reads {item['stage']!r}, expected 'set-ok'"
    )
    assert item["thumb"] == {"B": thumb}, f"the Binary reads back as {item['thumb']!r}"
    assert sorted(item["tiles"]["BS"]) == sorted(tiles), (
        f"the Binary Set reads back as {item['tiles']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
