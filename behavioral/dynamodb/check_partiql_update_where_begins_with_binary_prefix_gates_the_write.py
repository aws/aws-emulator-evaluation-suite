"""partiql-update-where-begins-with-binary-prefix-gates-the-write."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-update-where-begins-with-binary-prefix-gates-the-write"
GROUP = "partiql-conditions"
SERVICES = ["dynamodb"]

_HEADER = b"\x89PNG\r\n\x1a\n"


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
    """A PartiQL UPDATE whose WHERE holds begins_with(binaryAttr, ?) with a Binary parameter writes
    only when the parameter is a byte prefix of the stored value; another byte string refuses it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-functions.beginswith.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pqbwb-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "asset", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "asset", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: ddb.delete_table(TableName=t),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"asset": {"S": "thumb-7"}}
    ddb.put_item(TableName=table, Item={**key, "header": {"B": _HEADER},
                                        "stage": {"S": "uploaded"}})
    statement = (f'UPDATE "{table}" SET stage = ? WHERE asset = ? '
                 f'AND begins_with(header, ?)')

    def mark(stage: str, prefix: bytes):
        return ddb.execute_statement(
            Statement=statement,
            Parameters=[{"S": stage}, key["asset"], {"B": prefix}],
        )

    def stored() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    # Same length as a real prefix, last byte off by one.
    got = _refused(lambda: mark("rejected", b"\x89PNH"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"begins_with with a non-prefix Binary parameter answered {got!r}"
    )
    after_refusal = stored()
    assert after_refusal == {**key, "header": {"B": _HEADER}, "stage": {"S": "uploaded"}}, (
        f"a refused UPDATE changed the item to {after_refusal!r}"
    )

    mark("verified", _HEADER[:4])
    after_prefix = stored()
    assert after_prefix == {**key, "header": {"B": _HEADER}, "stage": {"S": "verified"}}, (
        f"a holding Binary prefix left the item as {after_prefix!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
