"""condition-size-of-multibyte-string-counts-utf16-units."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "condition-size-of-multibyte-string-counts-utf16-units"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

# Seven code points, eight UTF-16 units and thirteen UTF-8 bytes: the G clef lies outside the
# Basic Multilingual Plane, so its three counts all differ.
_WORD = "héllo€\U0001d11e"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _open_table(ctx, ddb) -> str:
    """An on-demand table keyed by a string `id`, ACTIVE, its delete registered."""
    name = ctx.unique_name("sim2real-sizecond-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, name))
    deadline = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 60.0))
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return name
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name} still {status!r} when its wait ran out")
        time.sleep(2)


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the update to be refused, but it returned {answer!r}")


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """size() of a String attribute in an UpdateItem condition counts its UTF-16 code units, not
    its code points or UTF-8 bytes, so a character outside the BMP counts as two.
    """
    ddb = ctx.client("dynamodb")
    table = _open_table(ctx, ddb)
    key = {"id": {"S": "label-1"}}
    ddb.put_item(TableName=table, Item={**key, "word": {"S": _WORD}, "hits": {"N": "0"}})
    n_points = len(_WORD)
    n_utf16 = len(_WORD.encode("utf-16-le")) // 2
    n_bytes = len(_WORD.encode("utf-8"))

    def _guarded(n: int):
        return lambda: ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET hits = hits + :one",
            ConditionExpression="size(word) = :n",
            ExpressionAttributeValues={":one": {"N": "1"}, ":n": {"N": str(n)}},
            ReturnValues="UPDATED_NEW",
        )

    applied = _guarded(n_utf16)()
    assert applied["Attributes"] == {"hits": {"N": "1"}}, (
        f"size(word) = {n_utf16} (UTF-16 units of {_WORD!r}) returned "
        f"{applied.get('Attributes')!r}, expected the update to apply and hits to become 1"
    )

    failed = ("ConditionalCheckFailedException", "The conditional request failed")
    for label, n in (("code points", n_points), ("UTF-8 bytes", n_bytes)):
        got = _refusal(_guarded(n))
        assert got == failed, (
            f"size(word) = {n} (the {label}) answered {got!r}, expected {failed!r}"
        )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored == {**key, "word": {"S": _WORD}, "hits": {"N": "1"}}, (
        f"a consistent read returned {stored!r}; only the UTF-16 condition may have applied"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
