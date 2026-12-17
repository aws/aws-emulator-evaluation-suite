"""update-expression-301-additions-rejected-while-301-assignments-apply."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-expression-301-additions-rejected-while-301-assignments-apply"
GROUP = "expression-limits"
SERVICES = ["dynamodb"]

_OVER_CAP = (
    "ValidationException",
    "1 validation error detected: Invalid UpdateExpression: "
    "The expression contains too many operators; operator count: 301",
)


def _refusal(call) -> tuple:
    """Return the (code, message) pair ``call`` is refused with; raise if it is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _sums(prefix: str, count: int) -> str:
    """A SET of ``count`` actions each holding one ``+``: ``count`` operators."""
    return "SET " + ",".join(f"{prefix}{i}=:n+:n" for i in range(count))


def _plain(prefix: str, count: int) -> str:
    """A SET of ``count`` plain assignments: the ``=`` of SET is not an operator."""
    return "SET " + ",".join(f"{prefix}{i}=:n" for i in range(count))


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An UpdateExpression's 300-operator cap counts each + but not SET's =: 301 additions are
    refused and write nothing, 300 additions write every sum, and 301 plain assignments apply.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-updcap-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    deadline = time.monotonic() + 120
    while ddb.describe_table(TableName=table)["Table"]["TableStatus"] != "ACTIVE":
        assert time.monotonic() < deadline, "the table did not become ACTIVE within 120 s"
        time.sleep(2)

    key = {"pk": {"S": "tally"}}
    ddb.put_item(TableName=table, Item=key)
    three = {":n": {"N": "3"}}

    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression=_sums("s", 301), ExpressionAttributeValues=three,
    ))
    assert got == _OVER_CAP, f"301 additions answered {got!r}, expected {_OVER_CAP!r}"
    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored == key, f"the refused update left the item as {sorted(stored)!r} attributes"

    ddb.update_item(
        TableName=table, Key=key, UpdateExpression=_sums("s", 300), ExpressionAttributeValues=three,
    )
    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    sums = {name: value for name, value in stored.items() if name != "pk"}
    expected = {f"s{i}": {"N": "6"} for i in range(300)}
    wrong = sorted(name for name in set(sums) | set(expected) if sums.get(name) != expected.get(name))
    assert not wrong, (
        f"300 additions of 3 + 3 stored {len(sums)} attributes; {len(wrong)} differ from 6, "
        f"first {[(name, sums.get(name)) for name in wrong[:3]]!r}"
    )

    ddb.update_item(
        TableName=table, Key=key, UpdateExpression=_plain("p", 301), ExpressionAttributeValues=three,
    )
    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    plain = {name: value for name, value in stored.items() if name.startswith("p") and name != "pk"}
    assert plain == {f"p{i}": {"N": "3"} for i in range(301)}, (
        f"301 plain assignments stored {len(plain)} p-attributes, expected 301 each equal to 3"
    )
    assert len(stored) == 1 + 300 + 301, f"the item holds {len(stored)} attributes, expected 602"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
