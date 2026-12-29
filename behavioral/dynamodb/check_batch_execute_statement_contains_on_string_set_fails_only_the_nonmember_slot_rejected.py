"""batch-execute-statement-contains-on-string-set-fails-only-the-nonmember-slot-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-execute-statement-contains-on-string-set-fails-only-the-nonmember-slot-rejected"
GROUP = "partiql"
SERVICES = ["dynamodb"]

_FAILED = ("ConditionalCheckFailed", "The conditional request failed")


def _drop_table(ddb, name: str) -> None:
    """Delete ``name`` and wait until DescribeTable no longer finds it; other failures raise."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _await_active(ddb, ctx, name: str) -> None:
    left = ctx.time_left()
    left = 240.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(180.0, left - 60.0))
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table never reached ACTIVE; last status {status!r}")
        time.sleep(2)


def _bump(table: str, key: str, member: str) -> dict:
    return {
        "Statement": f'UPDATE "{table}" SET "hits" = "hits" + 1 '
        f'WHERE "pk" = ? AND contains("roles", ?)',
        "Parameters": [{"S": key}, {"S": member}],
    }


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """In one BatchExecuteStatement, a WHERE contains() on a String Set fails only the slot whose
    set lacks the whole element, with ConditionalCheckFailed, while the member slot applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-functions.contains.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.multiplestatements.batching.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bes-ss-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _await_active(ddb, ctx, table)

    holder = {"pk": {"S": "member"}, "roles": {"SS": ["editor", "viewer"]}, "hits": {"N": "0"}}
    near = {"pk": {"S": "near-miss"}, "roles": {"SS": ["editors", "viewer"]}, "hits": {"N": "0"}}
    ddb.put_item(TableName=table, Item=holder)
    ddb.put_item(TableName=table, Item=near)

    answers = ddb.batch_execute_statement(
        Statements=[_bump(table, "member", "editor"), _bump(table, "near-miss", "editor")]
    )["Responses"]
    assert len(answers) == 2, f"two statements were sent but {len(answers)} answers came back"
    assert "Error" not in answers[0], (
        f"contains(roles, 'editor') on a set holding 'editor' failed its slot: {answers[0]!r}"
    )
    slot_error = answers[1].get("Error", {})
    got = (slot_error.get("Code"), slot_error.get("Message"))
    assert got == _FAILED, (
        f"contains(roles, 'editor') on a set holding only 'editors' answered {got!r}, "
        f"expected {_FAILED!r}"
    )

    def stored(key: str) -> dict:
        return ddb.get_item(
            TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True
        ).get("Item", {})

    applied = stored("member")
    assert applied.get("hits") == {"N": "1"}, f"the member slot left hits at {applied.get('hits')!r}"
    kept = stored("near-miss")
    assert kept.get("hits") == {"N": "0"}, (
        f"the failed slot still changed hits to {kept.get('hits')!r}"
    )
    assert sorted(kept.get("roles", {}).get("SS", [])) == ["editors", "viewer"], (
        f"the failed slot's roles read back as {kept.get('roles')!r}"
    )

    retry = ddb.batch_execute_statement(Statements=[_bump(table, "near-miss", "editors")])
    only = retry["Responses"]
    assert len(only) == 1 and "Error" not in only[0], (
        f"contains(roles, 'editors') on a set holding 'editors' was refused: {only!r}"
    )
    after = stored("near-miss")
    assert after.get("hits") == {"N": "1"}, (
        f"the whole-element neighbour left hits at {after.get('hits')!r}, expected 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
