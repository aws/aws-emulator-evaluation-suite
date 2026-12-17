"""partiql-update-remove-list-index-on-binary-set-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-update-remove-list-index-on-binary-set-rejected"
GROUP = "partiql"
SERVICES = ["dynamodb"]

_PATH_INVALID = "The document path provided in the update expression is invalid for update"


def _refused(call):
    """(code, message) of the error ``call`` raises; an accepted statement fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the statement was accepted: {answer!r}")


def _retire_table(ddb, name: str, budget_s: float) -> None:
    """DeleteTable, then wait until DescribeTable reports the table gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"{name!r} was not gone {budget_s:.0f}s after DeleteTable")
        time.sleep(2)


def _ready(ddb, name: str, budget_s: float) -> None:
    stop = time.monotonic() + budget_s
    while True:
        state = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if state == "ACTIVE":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"{name!r} is {state!r}, not ACTIVE, after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PartiQL UPDATE that REMOVEs an index of a Binary Set attribute is refused as an invalid
    document path and changes nothing, while REMOVE of a List index in the same form applies.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.update.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pqbsrm-")
    budget = max(30.0, (ctx.time_left() or 300.0) - 60.0)
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _retire_table(ddb, t, budget))
    _ready(ddb, table, budget)

    key = {"pk": {"S": "keyring"}}
    ddb.put_item(TableName=table, Item={
        **key,
        "fingerprints": {"BS": [b"\xa1", b"\xb2", b"\xc3"]},
        "history": {"L": [{"S": "first"}, {"S": "second"}, {"S": "third"}]},
    })

    def statement(path: str):
        return lambda: ddb.execute_statement(
            Statement=f'UPDATE "{table}" REMOVE {path} WHERE pk = ?',
            Parameters=[key["pk"]],
        )

    def stored() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item") or {}

    for path in ("fingerprints[0]", "fingerprints[2]"):
        got = _refused(statement(path))
        assert got == ("ValidationException", _PATH_INVALID), (
            f"UPDATE ... REMOVE {path} on a Binary Set answered {got!r}, expected "
            f"('ValidationException', {_PATH_INVALID!r})"
        )
    held = stored()
    assert sorted(held.get("fingerprints", {}).get("BS", [])) == [b"\xa1", b"\xb2", b"\xc3"], (
        f"the Binary Set after the refused statements is {held.get('fingerprints')!r}"
    )
    assert [e["S"] for e in held["history"]["L"]] == ["first", "second", "third"], (
        f"the List changed although nothing was applied: {held['history']!r}"
    )

    # Legal neighbour: the same statement on a List index removes that element.
    statement("history[1]")()
    after = stored()
    assert [e["S"] for e in after["history"]["L"]] == ["first", "third"], (
        f"REMOVE history[1] left {after['history']!r}, expected first and third"
    )
    assert sorted(after["fingerprints"]["BS"]) == [b"\xa1", b"\xb2", b"\xc3"], (
        f"the Binary Set changed beside the List REMOVE: {after['fingerprints']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
