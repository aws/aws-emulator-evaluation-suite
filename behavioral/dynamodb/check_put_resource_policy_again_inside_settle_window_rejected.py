"""put-resource-policy-again-inside-settle-window-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-resource-policy-again-inside-settle-window-rejected"
GROUP = "resource-policy"
SERVICES = ["dynamodb"]

#: The guide holds a table's next policy write for 15 s after a successful one; the waits below
#: allow several times that before giving up.
_SETTLE_S = 120


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _policy(ctx, arn: str, actions: list) -> str:
    partition = arn.split(":")[1]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": actions,
            "Resource": arn,
        }],
    })


def _actions(doc: str) -> list:
    stmt = json.loads(doc)["Statement"]
    stmt = stmt[0] if isinstance(stmt, list) else stmt
    act = stmt["Action"]
    return sorted(act) if isinstance(act, list) else [act]


def _served(ddb, arn: str, revision: str, deadline: float) -> dict:
    """Poll GetResourcePolicy until it serves ``revision``; raise at the deadline."""
    last = None
    while True:
        try:
            last = ddb.get_resource_policy(ResourceArn=arn)
            if last.get("RevisionId") == revision:
                return last
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "PolicyNotFoundException":
                raise
            last = exc.response["Error"]
        if time.monotonic() > deadline:
            raise AssertionError(f"GetResourcePolicy never served revision {revision!r}; last {last!r}")
        time.sleep(2)


def _put_when_free(ddb, arn: str, doc: str, deadline: float) -> str:
    """PutResourcePolicy, resent while the table answers ResourceInUseException (at most 30 tries)."""
    for _ in range(30):
        try:
            return ddb.put_resource_policy(ResourceArn=arn, Policy=doc)["RevisionId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException" or time.monotonic() > deadline:
                raise
        time.sleep(2)
    raise AssertionError("PutResourcePolicy stayed refused for 30 attempts")


def _drop(ddb, table: str) -> None:
    """Delete the table, waiting out a policy write still in progress, then wait until it is gone."""
    for attempt in range(10):
        try:
            ddb.delete_table(TableName=table)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
            time.sleep(min(10.0, 2 ** attempt))
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


# timing:real-time — cooldown: 15 s https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """A second PutResourcePolicy sent right after a successful one on the same table is refused and
    leaves the first policy in force; once the table settles the identical second put applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-rbp-window-")
    arn = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(lambda t=table: _drop(ddb, t))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    first = _policy(ctx, arn, ["dynamodb:GetItem"])
    second = _policy(ctx, arn, ["dynamodb:GetItem", "dynamodb:Query"])

    rev1 = ddb.put_resource_policy(ResourceArn=arn, Policy=first)["RevisionId"]
    code, message = _refusal(lambda: ddb.put_resource_policy(ResourceArn=arn, Policy=second))
    assert (code, message) == ("ResourceInUseException", (
        "Attempt to change a resource which is still in use: Table is pending previous "
        f"resource-based policy update: {table}"
    )), (
        f"a policy put right after another gave {code!r} {message!r}"
    )

    held = _served(ddb, arn, rev1, time.monotonic() + _SETTLE_S)
    assert _actions(held["Policy"]) == ["dynamodb:GetItem"], (
        f"the refused put changed the stored policy: {held['Policy']!r}"
    )

    rev2 = _put_when_free(ddb, arn, second, time.monotonic() + _SETTLE_S)
    assert rev2 != rev1, f"the applied second policy kept the first revision {rev1!r}"
    now = _served(ddb, arn, rev2, time.monotonic() + _SETTLE_S)
    assert _actions(now["Policy"]) == ["dynamodb:GetItem", "dynamodb:Query"], (
        f"after the table settled GetResourcePolicy serves {now['Policy']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
