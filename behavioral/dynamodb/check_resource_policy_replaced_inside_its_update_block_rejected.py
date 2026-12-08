"""resource-policy-replaced-inside-its-update-block-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'resource-policy-replaced-inside-its-update-block-rejected'
GROUP = 'resource-policy'
SERVICES = ['dynamodb']

_KEY = "acct"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete the table, waiting out a pending policy update, then wait until it is gone."""
    pause = 2.0
    for attempt in range(10):
        try:
            ddb.delete_table(TableName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _grant(ctx, table_arn: str, actions: list[str]) -> dict:
    """A policy letting this account's root principal run ``actions`` on the table."""
    partition = table_arn.split(":")[1]
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnAccountReads",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": actions,
            "Resource": table_arn,
        }],
    }


def _actions(policy_text: str) -> list[str]:
    """The sorted actions of a stored one-statement policy; AWS may return one action bare."""
    stmt = json.loads(policy_text)["Statement"]
    stmt = stmt[0] if isinstance(stmt, list) else stmt
    act = stmt["Action"]
    return sorted(act if isinstance(act, list) else [act])


def _stored(ddb, arn: str, revision: str, *, budget_s: float = 60.0) -> dict:
    """GetResourcePolicy once it serves ``revision``; the read is eventually consistent."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            got = ddb.get_resource_policy(ResourceArn=arn)
            last = got.get("RevisionId")
            if last == revision:
                return got
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "PolicyNotFoundException":
                raise
            last = "PolicyNotFoundException"
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GetResourcePolicy never served the put revision within {budget_s}s; last saw {last!r}"
            )
        time.sleep(1.0)


# timing:real-time — cooldown: 15 s https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/rbac-considerations.html
@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """Replacing a table's resource policy right after a successful put is refused and keeps the
    first document, and the same replacement goes through once the update block has passed.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/rbac-considerations.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-rbp-block-")
    created = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": _KEY, "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": _KEY, "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    arn = created["TableDescription"]["TableArn"]

    first = _grant(ctx, arn, ["dynamodb:GetItem"])
    second = _grant(ctx, arn, ["dynamodb:GetItem", "dynamodb:Query"])

    rev1 = ddb.put_resource_policy(ResourceArn=arn, Policy=json.dumps(first))["RevisionId"]

    refused = _refusal(lambda: ddb.put_resource_policy(ResourceArn=arn, Policy=json.dumps(second)))
    assert refused == (
        "ResourceInUseException",
        "Attempt to change a resource which is still in use: "
        f"Table is pending previous resource-based policy update: {table}",
    ), (
        f"a replacement put right after a successful one gave {refused!r}"
    )

    kept = _stored(ddb, arn, rev1)
    assert _actions(kept["Policy"]) == ["dynamodb:GetItem"], (
        f"after the refused replacement the table serves actions {_actions(kept['Policy'])!r}, "
        f"expected the first document's ['dynamodb:GetItem']"
    )

    rev2 = None
    pause = 2.0
    for attempt in range(10):
        try:
            rev2 = ddb.put_resource_policy(ResourceArn=arn, Policy=json.dumps(second))["RevisionId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 4.0)
    assert rev2 is not None and rev2 != rev1, (
        f"the replacement after the block minted revision {rev2!r}; expected one other than the first"
    )

    served = _stored(ddb, arn, rev2)
    assert _actions(served["Policy"]) == ["dynamodb:GetItem", "dynamodb:Query"], (
        f"after the block the table serves actions {_actions(served['Policy'])!r}, "
        f"expected the replacement's GetItem and Query"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
