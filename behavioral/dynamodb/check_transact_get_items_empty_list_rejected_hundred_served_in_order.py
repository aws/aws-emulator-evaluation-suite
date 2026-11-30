"""transact-get-items-empty-list-rejected-hundred-served-in-order."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'transact-get-items-empty-list-rejected-hundred-served-in-order'
GROUP = 'transactions'
SERVICES = ['dynamodb']

_PRESENT = {7: "seven", 50: "fifty", 99: "ninety-nine"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _gets(table: str, indices) -> list[dict]:
    return [{"Get": {"TableName": table, "Key": {"slot": {"N": str(i)}}}} for i in indices]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """TransactGetItems refuses an empty TransactItems list, and serves 1 and exactly 100 gets with
    one response per get in request order, empty where no item is stored.
    """
    ddb = ctx.client("dynamodb")
    # The SDK refuses an empty list before sending it; the service's own answer is the subject.
    raw = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-tget-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "slot", "AttributeType": "N"}],
        KeySchema=[{"AttributeName": "slot", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    for slot, label in _PRESENT.items():
        ddb.put_item(TableName=table, Item={"slot": {"N": str(slot)}, "label": {"S": label}})

    got = _refusal(lambda: raw.transact_get_items(TransactItems=[]))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'TransactItems' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    ), f"an empty TransactItems list answered {got!r}"

    single = raw.transact_get_items(TransactItems=_gets(table, [50]))["Responses"]
    assert single == [{"Item": {"slot": {"N": "50"}, "label": {"S": "fifty"}}}], (
        f"a one-get transaction returned {single!r}"
    )

    # Highest slot first, so a target that sorts by key instead of keeping request order fails.
    order = list(range(99, -1, -1))
    responses = raw.transact_get_items(TransactItems=_gets(table, order))["Responses"]
    assert len(responses) == 100, f"100 gets returned {len(responses)} responses"
    expected = [
        {"Item": {"slot": {"N": str(i)}, "label": {"S": _PRESENT[i]}}} if i in _PRESENT else {}
        for i in order
    ]
    wrong = [(i, r) for i, r, e in zip(order, responses, expected) if r != e]
    assert not wrong, f"{len(wrong)} response(s) did not match their get, first: {wrong[:3]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
