"""delete-item-on-a-partition-a-resource-policy-denies-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-item-on-a-partition-a-resource-policy-denies-rejected"
GROUP = "authorization"
SERVICES = ["dynamodb"]

_GUARDED = "guarded"
_OPEN = "open"


def _remove_table(ddb, name):
    """Delete the table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _key(owner):
    return {"owner": {"S": owner}}


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _guard_probe(ddb, table):
    """A DeleteItem whose condition never holds on the stored item, so it can never remove it."""
    return _refusal(lambda: ddb.delete_item(
        TableName=table, Key=_key(_GUARDED), ConditionExpression="attribute_not_exists(payload)"))


def _until_probe(ddb, table, code, streak, ctx):
    """Poll the guard probe until it answers ``code`` ``streak`` times in a row (policy propagation)."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(180.0, left - 120.0))
    run, last, delay = 0, None, 1.0
    while True:
        last = _guard_probe(ddb, table)
        run = run + 1 if last[0] == code else 0
        if run >= streak:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the guard probe never answered {code} {streak} times in a row; "
                                 f"last answer {last!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A table resource policy denying dynamodb:DeleteItem on one leading key refuses DeleteItem on
    that partition with AccessDeniedException and keeps the item, while a delete of another partition
    is applied; a transactional Delete of the partition is refused the same way.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/rbac-examples.html
    """
    ddb = ctx.client("dynamodb")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:(iam|sts)::{ctx.account}:.+", caller), (
        f"the caller identity is not an ARN in this account: {caller.split(':')[:5]!r}")

    table = ctx.unique_name("sim2real-dirbp-")
    created = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "owner", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "owner", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    table_arn = created["TableArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:dynamodb:{re.escape(ctx.region)}:{ctx.account}:table/{re.escape(table)}",
        table_arn), f"CreateTable returned a TableArn of an unexpected form for {table!r}"
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    for owner in (_GUARDED, _OPEN):
        ddb.put_item(TableName=table, Item=dict(_key(owner), payload={"S": f"{owner}-data"}))

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "NoDeletesOnGuardedPartition",
            "Effect": "Deny",
            "Principal": {"AWS": f"arn:{table_arn.split(':')[1]}:iam::{ctx.account}:root"},
            "Action": "dynamodb:DeleteItem",
            "Resource": table_arn,
            "Condition": {"ForAllValues:StringEquals": {"dynamodb:LeadingKeys": [_GUARDED]}},
        }],
    }
    put = ddb.put_resource_policy(ResourceArn=table_arn, Policy=json.dumps(policy))
    rev = put.get("RevisionId")
    assert isinstance(rev, str) and 1 <= len(rev) <= 255, (
        f"PutResourcePolicy returned RevisionId {rev!r}, expected a string of 1 to 255 characters")
    _until_probe(ddb, table, "AccessDeniedException", 3, ctx)

    denied = (
        "AccessDeniedException",
        f"User: {caller} is not authorized to perform: dynamodb:DeleteItem on resource: "
        f"{table_arn} with an explicit deny in a resource-based policy",
    )
    got = _refusal(lambda: ddb.delete_item(TableName=table, Key=_key(_GUARDED)))
    assert got == denied, f"the delete on the guarded partition was refused with {got!r}"

    # The legal neighbour: a partition the condition does not match is deleted.
    ddb.delete_item(TableName=table, Key=_key(_OPEN))
    opened = ddb.get_item(TableName=table, Key=_key(_OPEN), ConsistentRead=True)
    assert "Item" not in opened, f"the open partition's item survived its delete: {opened!r}"

    kept = ddb.get_item(TableName=table, Key=_key(_GUARDED), ConsistentRead=True).get("Item")
    assert kept == dict(_key(_GUARDED), payload={"S": f"{_GUARDED}-data"}), (
        f"the guarded item reads {kept!r} after its delete was refused")

    # A Delete inside TransactWriteItems is authorized as dynamodb:DeleteItem too.
    txn = _refusal(lambda: ddb.transact_write_items(TransactItems=[
        {"Delete": {"TableName": table, "Key": _key(_GUARDED)}}]))
    assert txn == denied, f"the transactional delete on the guarded partition was refused with {txn!r}"
    still = ddb.get_item(TableName=table, Key=_key(_GUARDED), ConsistentRead=True).get("Item")
    assert still == kept, f"the guarded item reads {still!r} after the refused transaction"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
