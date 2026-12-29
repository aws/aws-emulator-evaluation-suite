"""table-policy-deny-on-table-arn-leaves-index-query-served-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "table-policy-deny-on-table-arn-leaves-index-query-served-rejected"
GROUP = "resource-policy"
SERVICES = ["dynamodb"]

# A table's resource policy takes effect some time after the put returns; every wait below
# polls its own condition with backoff inside this bound.
_ENFORCE_BUDGET_S = 600.0
_HOLD_BUDGET_S = 180.0
_GSI = "bySize"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _past_hold(fn, budget_s: float):
    """Call ``fn``, retrying while the table answers ResourceInUseException after a policy change."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"still in use after {budget_s}s: {exc}") from exc
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _delete_and_wait(ddb, name: str) -> None:
    _past_hold(lambda: ddb.delete_table(TableName=name), _HOLD_BUDGET_S)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _revision(answer: dict) -> str:
    """The RevisionId a PutResourcePolicy answer carries, checked against its modeled length 1-255."""
    rev = answer.get("RevisionId")
    assert isinstance(rev, str) and 1 <= len(rev) <= 255, (
        f"PutResourcePolicy returned RevisionId {rev!r}, not a string of 1-255 characters"
    )
    return rev


def _base_query(ddb, table: str) -> list[dict]:
    return ddb.query(
        TableName=table, ConsistentRead=True,
        KeyConditionExpression="sku = :s",
        ExpressionAttributeValues={":s": {"S": "box-1"}},
    )["Items"]


def _gsi_query(ddb, table: str) -> list[str]:
    items = ddb.query(
        TableName=table, IndexName=_GSI,
        KeyConditionExpression="size_band = :b",
        ExpressionAttributeValues={":b": {"S": "large"}},
    )["Items"]
    return sorted(i["sku"]["S"] for i in items)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A table policy Deny on dynamodb:Query naming only the table ARN refuses Query on the base
    table but not on its GSI, whose ARN the statement does not cover; deleting the policy lets the
    base-table Query through again.
    """
    ddb = ctx.client("dynamodb")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    table = ctx.unique_name("sim2real-tbldeny-")

    created = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "sku", "AttributeType": "S"},
            {"AttributeName": "size_band", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[{
            "IndexName": _GSI,
            "KeySchema": [{"AttributeName": "size_band", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_and_wait(ddb, table), "ResourceNotFoundException"))
    table_arn = created["TableDescription"]["TableArn"]
    assert table_arn == (
        f"arn:{table_arn.split(':')[1]}:dynamodb:{ctx.region}:{ctx.account}:table/{table}"
    ), f"CreateTable returned a table ARN of unexpected form: {table_arn!r}"
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    ddb.put_item(TableName=table, Item={"sku": {"S": "box-1"}, "size_band": {"S": "large"}})
    ddb.put_item(TableName=table, Item={"sku": {"S": "box-2"}, "size_band": {"S": "large"}})
    ddb.put_item(TableName=table, Item={"sku": {"S": "box-3"}, "size_band": {"S": "small"}})
    assert _base_query(ddb, table) == [{"sku": {"S": "box-1"}, "size_band": {"S": "large"}}], (
        "before any policy the base-table Query did not return box-1"
    )
    # The GSI is eventually consistent with the table: poll until both large items are indexed.
    deadline = time.monotonic() + 120
    while (listed := _gsi_query(ddb, table)) != ["box-1", "box-2"]:
        assert time.monotonic() < deadline, f"before any policy the GSI Query returned {listed!r}"
        time.sleep(2)

    ctx.on_cleanup(_teardown(
        lambda: _past_hold(lambda: ddb.delete_resource_policy(ResourceArn=table_arn), _HOLD_BUDGET_S),
        "PolicyNotFoundException",
    ))
    deny = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "NoQueryOnTheTableItself",
            "Effect": "Deny",
            "Principal": {"AWS": caller},
            "Action": "dynamodb:Query",
            "Resource": table_arn,
        }],
    })
    # A different document first, so the Deny's revision is compared with another one.
    earlier = _revision(ddb.put_resource_policy(ResourceArn=table_arn, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ReadDescriptionOnly",
            "Effect": "Allow",
            "Principal": {"AWS": caller},
            "Action": "dynamodb:DescribeTable",
            "Resource": table_arn,
        }],
    })))
    deny_rev = _revision(_past_hold(
        lambda: ddb.put_resource_policy(ResourceArn=table_arn, Policy=deny), _HOLD_BUDGET_S
    ))
    assert deny_rev != earlier, "a changed policy document kept the earlier RevisionId"
    repeat = _revision(_past_hold(
        lambda: ddb.put_resource_policy(ResourceArn=table_arn, Policy=deny), _HOLD_BUDGET_S
    ))
    assert repeat == deny_rev, "putting the identical document again changed its RevisionId"

    deadline = time.monotonic() + _ENFORCE_BUDGET_S
    pause = 2.0
    while True:
        try:
            _base_query(ddb, table)
        except ClientError as exc:
            refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        assert time.monotonic() < deadline, (
            f"the Deny on the table's Query was not enforced within {_ENFORCE_BUDGET_S}s"
        )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    expected = ("AccessDeniedException", (
        f"User: {caller} is not authorized to perform: dynamodb:Query on resource: {table_arn} "
        "with an explicit deny in a resource-based policy"
    ))
    assert refused == expected, f"the base-table Query answered {refused!r}, expected {expected!r}"

    on_gsi = _gsi_query(ddb, table)
    assert on_gsi == ["box-1", "box-2"], (
        f"Query on the GSI, whose ARN the Deny does not name, returned {on_gsi!r}"
    )

    _past_hold(lambda: ddb.delete_resource_policy(ResourceArn=table_arn), _HOLD_BUDGET_S)
    deadline = time.monotonic() + _ENFORCE_BUDGET_S
    pause = 2.0
    while True:
        try:
            restored = _base_query(ddb, table)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            assert time.monotonic() < deadline, (
                f"the base-table Query stayed denied {_ENFORCE_BUDGET_S}s after the policy was deleted"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    assert restored == [{"sku": {"S": "box-1"}, "size_band": {"S": "large"}}], (
        f"after the policy was deleted the base-table Query returned {restored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
