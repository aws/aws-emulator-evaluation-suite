"""partiql-update-where-contains-on-binary-attribute-matches-byte-run."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-update-where-contains-on-binary-attribute-matches-byte-run"
GROUP = "partiql-conditions"
SERVICES = ["dynamodb"]

_FRAME = bytes([0x00, 0x11, 0x22, 0x33, 0x44])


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PartiQL UPDATE whose WHERE holds contains(binaryAttr, ?) writes for a contiguous byte run
    of the stored Binary value and refuses bytes that appear in it only apart.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-functions.contains.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pqcb-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "probe", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "probe", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: ddb.delete_table(TableName=t),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"probe": {"S": "sensor-3"}}
    ddb.put_item(TableName=table, Item={**key, "frame": {"B": _FRAME}, "seen": {"N": "0"}})

    def count_if_contains(needle: bytes):
        return ddb.execute_statement(
            Statement=f'UPDATE "{table}" SET seen = seen + 1 '
                      f'WHERE probe = ? AND contains(frame, ?)',
            Parameters=[key["probe"], {"B": needle}],
        )

    def stored() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    count_if_contains(bytes([0x22, 0x33]))
    first = stored()
    assert first == {**key, "frame": {"B": _FRAME}, "seen": {"N": "1"}}, (
        f"contains with an inner byte run left the item as {first!r}"
    )

    got = _refused(lambda: count_if_contains(bytes([0x11, 0x33])))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"contains with bytes present only apart answered {got!r}"
    )
    held = stored()
    assert held == first, f"a refused UPDATE changed the item to {held!r}"

    count_if_contains(_FRAME)
    final = stored()
    assert final == {**key, "frame": {"B": _FRAME}, "seen": {"N": "2"}}, (
        f"contains with the whole stored value left the item as {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
