"""update-list-append-on-binary-set-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-list-append-on-binary-set-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_WRONG_TYPE = "An operand in the update expression has an incorrect data type"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _open_table(ctx, ddb) -> str:
    """An on-demand table keyed by a string `id`, ACTIVE, its delete registered."""
    name = ctx.unique_name("sim2real-bsappend-")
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


def _blobs(item: dict, attr: str) -> list[bytes]:
    return sorted(item[attr]["BS"])


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """list_append over a stored Binary Set is refused as a wrong operand type and leaves the set
    as it was; the same append on a List applies, and ADD grows the Binary Set instead.
    """
    ddb = ctx.client("dynamodb")
    table = _open_table(ctx, ddb)
    key = {"id": {"S": "blob-holder"}}
    original = {
        **key,
        "digests": {"BS": [b"\x01\x02", b"\x03\x04"]},
        "chunks": {"L": [{"B": b"\x01\x02"}]},
    }
    ddb.put_item(TableName=table, Item=original)
    more = {"L": [{"B": b"\x05\x06"}]}

    def _append_to(attr: str):
        return lambda: ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #t = list_append(#t, :more)",
            ExpressionAttributeNames={"#t": attr},
            ExpressionAttributeValues={":more": more},
            ReturnValues="UPDATED_NEW",
        )

    code, message = _refusal(_append_to("digests"))
    assert (code, message) == ("ValidationException", _WRONG_TYPE), (
        f"list_append(digests, :more) with digests stored as BS answered {code!r} ({message!r}), "
        f"expected ValidationException {_WRONG_TYPE!r}"
    )

    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert _blobs(unchanged, "digests") == _blobs(original, "digests"), (
        f"the refused append still changed digests to {unchanged['digests']!r}"
    )
    assert unchanged["chunks"] == original["chunks"], (
        f"the refused append changed chunks to {unchanged['chunks']!r}"
    )

    appended = _append_to("chunks")()
    assert appended["Attributes"] == {"chunks": {"L": [{"B": b"\x01\x02"}, {"B": b"\x05\x06"}]}}, (
        f"list_append(chunks, :more) on a List returned {appended.get('Attributes')!r}"
    )

    grown = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="ADD digests :more",
        ExpressionAttributeValues={":more": {"BS": [b"\x05\x06"]}},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert _blobs(grown, "digests") == [b"\x01\x02", b"\x03\x04", b"\x05\x06"], (
        f"ADD digests :more returned {grown!r}, expected the Binary Set to gain one member"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert _blobs(final, "digests") == [b"\x01\x02", b"\x03\x04", b"\x05\x06"], (
        f"a consistent read shows digests {final['digests']!r}"
    )
    assert final["chunks"] == {"L": [{"B": b"\x01\x02"}, {"B": b"\x05\x06"}]}, (
        f"a consistent read shows chunks {final['chunks']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
