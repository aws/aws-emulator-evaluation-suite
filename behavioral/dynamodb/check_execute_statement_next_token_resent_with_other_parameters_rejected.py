"""execute-statement-next-token-resent-with-other-parameters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'execute-statement-next-token-resent-with-other-parameters-rejected'
GROUP = 'read-consistency'
SERVICES = ['dynamodb']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> ClientError:
    """The ClientError ``fn`` raises; an answer instead is a failure that quotes it."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the resumed select was expected to be refused, yet it answered {answer!r}")


def _remove_table(ddb, name: str) -> None:
    _teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException")()
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _sort_keys_to_end(ddb, statement: str, params: list, token: str | None) -> list[str]:
    """Sort keys of every remaining page of a strongly consistent select at Limit=1."""
    found: list[str] = []
    request = {"Statement": statement, "Parameters": params, "Limit": 1, "ConsistentRead": True}
    for _ in range(10):
        if token:
            request["NextToken"] = token
        page = ddb.execute_statement(**request)
        found.extend(item["sk"]["S"] for item in page["Items"])
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError(f"the select still carried a NextToken after reading {found!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PartiQL NextToken resumes only the request that issued it: resent with other Parameters it
    is refused with ValidationException, while its own parameters resume a strongly consistent
    read that holds the writes made between pages.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_ExecuteStatement.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.select.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-qltoken-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "S"},
        ],
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _remove_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    for owner, sort_key in (("harbor", "k1"), ("harbor", "k3"), ("harbor", "k5"),
                            ("meadow", "k1"), ("meadow", "k2")):
        ddb.put_item(TableName=table, Item={"pk": {"S": owner}, "sk": {"S": sort_key}})

    statement = f'SELECT pk, sk FROM "{table}" WHERE pk = ?'
    harbor = [{"S": "harbor"}]
    meadow = [{"S": "meadow"}]

    first = ddb.execute_statement(
        Statement=statement, Parameters=harbor, Limit=1, ConsistentRead=True
    )
    assert [i["sk"]["S"] for i in first["Items"]] == ["k1"], (
        f"the first Limit=1 page of harbor held {first['Items']!r}, expected only k1"
    )
    token = first.get("NextToken")
    assert isinstance(token, str) and 1 <= len(token) <= 32768, (
        f"the first page carried NextToken of type {type(token).__name__} and length "
        f"{len(token) if isinstance(token, str) else None}, expected a 1..32768 character string"
    )

    # Writes between pages: one item added ahead of the cursor, one removed ahead of it.
    ddb.put_item(TableName=table, Item={"pk": {"S": "harbor"}, "sk": {"S": "k2"}})
    ddb.delete_item(TableName=table, Key={"pk": {"S": "harbor"}, "sk": {"S": "k5"}})

    refusal = _refused(lambda: ddb.execute_statement(
        Statement=statement, Parameters=meadow, Limit=1, ConsistentRead=True, NextToken=token
    ))
    code = refusal.response["Error"]["Code"]
    message = refusal.response["Error"].get("Message")
    assert code == "ValidationException", f"a token resent with other parameters answered {code!r}"
    assert message == "NextToken does not match request", (
        f"a token resent with other parameters was refused with message {message!r}"
    )

    # The same parameters without the token are served in full.
    fresh_meadow = _sort_keys_to_end(ddb, statement, meadow, None)
    assert fresh_meadow == ["k1", "k2"], (
        f"a fresh select of meadow returned sort keys {fresh_meadow!r}, expected ['k1', 'k2']"
    )

    # The refused call left the token usable: its own request resumes after k1 and sees the writes.
    resumed = _sort_keys_to_end(ddb, statement, harbor, token)
    assert resumed == ["k2", "k3"], (
        f"resuming harbor after k1 returned sort keys {resumed!r}, expected ['k2', 'k3'] "
        "(k2 written after the first page, k5 deleted after it)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
