"""transact-write-items-hundred-actions-cancelled-by-final-condition-check-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-items-hundred-actions-cancelled-by-final-condition-check-rejected"
GROUP = "transactions"
SERVICES = ["dynamodb"]

PUT_COUNT = 99
GUARD_KEY = "gate-record"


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


def _refusal(fn):
    """The ClientError response ``fn`` raises; an unexpected success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the 100-action transaction was expected to be cancelled but committed: {result!r}")


def _stored(ddb, table: str) -> dict:
    """Every item in ``table`` by partition key, read strongly consistent across all pages."""
    found = {}
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        for item in page["Items"]:
            found[item["pk"]["S"]] = item
    return found


def _actions(table: str, wanted_rev: str) -> list:
    """99 Puts of distinct rows, then one ConditionCheck on the guard item as the 100th action."""
    puts = [
        {"Put": {"TableName": table, "Item": {"pk": {"S": f"slot-{n:03d}"}, "ordinal": {"N": str(n)}}}}
        for n in range(PUT_COUNT)
    ]
    guard = {
        "ConditionCheck": {
            "TableName": table,
            "Key": {"pk": {"S": GUARD_KEY}},
            "ConditionExpression": "rev = :wanted",
            "ExpressionAttributeValues": {":wanted": {"N": wanted_rev}},
        }
    }
    return puts + [guard]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A 100-action transaction whose last ConditionCheck fails is cancelled whole, with 100 reasons in
    request order (99 None, then ConditionalCheckFailed); once the guard holds, the same 100 commit.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-txcap-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    ddb.put_item(TableName=table, Item={"pk": {"S": GUARD_KEY}, "rev": {"N": "1"}})

    err = _refusal(lambda: ddb.transact_write_items(TransactItems=_actions(table, "2")))
    expected_codes = ["None"] * PUT_COUNT + ["ConditionalCheckFailed"]
    got = (err["Error"]["Code"], err["Error"]["Message"])
    want = (
        "TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons "
        f"[{', '.join(expected_codes)}]",
    )
    assert got == want, f"expected {want!r}, got {got!r}"

    reasons = err.get("CancellationReasons")
    assert isinstance(reasons, list), f"the cancellation carried no CancellationReasons list: {reasons!r}"
    codes = [r.get("Code") for r in reasons]
    assert codes == expected_codes, (
        f"expected 100 reasons in request order, 99 'None' then 'ConditionalCheckFailed'; "
        f"got {len(codes)} reasons: {codes!r}"
    )
    with_message = [i for i, r in enumerate(reasons[:PUT_COUNT]) if "Message" in r]
    assert with_message == [], f"reasons for actions that had no error carried a Message at {with_message!r}"
    assert reasons[-1].get("Message") == "The conditional request failed", (
        f"the failed ConditionCheck's reason message was {reasons[-1].get('Message')!r}"
    )

    after_refusal = _stored(ddb, table)
    assert sorted(after_refusal) == [GUARD_KEY], (
        f"a cancelled transaction must write none of its 99 Puts; table holds {len(after_refusal)} "
        f"items: {sorted(after_refusal)[:5]!r}"
    )
    assert after_refusal[GUARD_KEY].get("rev") == {"N": "1"}, (
        f"the guard item changed: {after_refusal[GUARD_KEY]!r}"
    )

    ddb.transact_write_items(TransactItems=_actions(table, "1"))

    after_commit = _stored(ddb, table)
    expected_keys = sorted([GUARD_KEY] + [f"slot-{n:03d}" for n in range(PUT_COUNT)])
    assert sorted(after_commit) == expected_keys, (
        f"the satisfied 100-action transaction must write all 99 Puts; table holds "
        f"{len(after_commit)} items"
    )
    wrong = [k for k in expected_keys if k != GUARD_KEY and after_commit[k]["ordinal"] != {"N": str(int(k[5:]))}]
    assert wrong == [], f"rows stored the wrong ordinal: {wrong[:5]!r}"
    assert after_commit[GUARD_KEY] == {"pk": {"S": GUARD_KEY}, "rev": {"N": "1"}}, (
        f"a ConditionCheck must leave its item untouched, got {after_commit[GUARD_KEY]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
