"""execute-statement-next-token-over-32768-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'execute-statement-next-token-over-32768-rejected'
GROUP = 'validation'
SERVICES = ['dynamodb']


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {out!r}")


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A PartiQL SELECT resumed with a NextToken of 32769 characters is refused on the length
    bound, while the tokens the service minted page through every item exactly once.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pqltok-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    skus = {"sku-a", "sku-b", "sku-c"}
    for sku in sorted(skus):
        ddb.put_item(TableName=table, Item={"sku": {"S": sku}})

    stmt = f'SELECT sku FROM "{table}"'
    seen: list[str] = []
    token = None
    for _ in range(10):
        kwargs = {"Statement": stmt, "Limit": 1, "ConsistentRead": True}
        if token:
            kwargs["NextToken"] = token
        page = ddb.execute_statement(**kwargs)
        seen += [i["sku"]["S"] for i in page["Items"]]
        token = page.get("NextToken")
        if not token:
            break
    assert token is None, f"pagination did not finish within 10 pages; saw {seen!r}"
    assert sorted(seen) == sorted(skus), f"minted tokens paged to {sorted(seen)!r}, expected {sorted(skus)!r}"

    long_token = "Z" * 32769
    got = _refusal(lambda: ddb.execute_statement(Statement=stmt, NextToken=long_token))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{long_token}' at 'nextToken' failed to satisfy "
        "constraint: Member must have length less than or equal to 32768",
    )
    assert got[0] == want[0] and got == want, (
        f"32769-character NextToken: expected {want[0]!r} with the length message, "
        f"got {got[0]!r}: {got[1][:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
