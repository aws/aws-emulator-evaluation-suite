"""update-set-nested-path-under-boolean-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-set-nested-path-under-boolean-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_BAD_PATH = "The document path provided in the update expression is invalid for update"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _open_table(ctx, ddb) -> str:
    """An on-demand table keyed by a string `id`, ACTIVE, its delete registered."""
    name = ctx.unique_name("sim2real-boolpath-")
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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """SET through a nested path whose parent is a stored BOOL is refused as an invalid document
    path and changes nothing, while the same nested SET under a Map parent applies.
    """
    ddb = ctx.client("dynamodb")
    table = _open_table(ctx, ddb)
    key = {"id": {"S": "profile-3"}}
    original = {**key, "enabled": {"BOOL": True}, "prefs": {"M": {}}}
    ddb.put_item(TableName=table, Item=original)

    def _set_nested(parent: str):
        return lambda: ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #p.#c = :v",
            ExpressionAttributeNames={"#p": parent, "#c": "mode"},
            ExpressionAttributeValues={":v": {"S": "dark"}},
            ReturnValues="UPDATED_NEW",
        )

    code, message = _refusal(_set_nested("enabled"))
    assert (code, message) == ("ValidationException", _BAD_PATH), (
        f"SET enabled.mode with enabled stored as BOOL answered {code!r} ({message!r}), "
        f"expected ValidationException {_BAD_PATH!r}"
    )

    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert unchanged == original, (
        f"the refused update still changed the item: {unchanged!r}, expected {original!r}"
    )

    applied = _set_nested("prefs")()
    assert applied["Attributes"] == {"prefs": {"M": {"mode": {"S": "dark"}}}}, (
        f"SET prefs.mode under a Map parent returned {applied.get('Attributes')!r}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    expected = {**key, "enabled": {"BOOL": True}, "prefs": {"M": {"mode": {"S": "dark"}}}}
    assert final == expected, f"a consistent read returned {final!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
