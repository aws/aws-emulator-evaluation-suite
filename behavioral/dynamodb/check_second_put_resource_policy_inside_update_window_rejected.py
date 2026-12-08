"""second-put-resource-policy-inside-update-window-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-put-resource-policy-inside-update-window-rejected"
GROUP = "resource-policy"
SERVICES = ["dynamodb"]

_PENDING_HEAD = (
    "Attempt to change a resource which is still in use: "
    "Table is pending previous resource-based policy update: "
)
_REVISION = r"[0-9]{1,255}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn) -> tuple[str, str]:
    """What ``fn`` was refused with, as ``(code, message)``; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused; it returned {out!r}")


def _while_in_use(fn):
    """``fn()``, re-sent with growing pauses while DynamoDB answers ResourceInUseException."""
    pause = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    raise AssertionError("unreachable")


def _drop(ddb, name: str) -> None:
    _while_in_use(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _policy_at(ddb, arn: str, revision: str, budget_s: float = 60.0) -> dict:
    """GetResourcePolicy once it reports ``revision``; a put becomes readable after a short lag."""
    deadline = time.monotonic() + budget_s
    seen = None
    while time.monotonic() < deadline:
        try:
            seen = ddb.get_resource_policy(ResourceArn=arn)
            if seen["RevisionId"] == revision:
                return seen
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "PolicyNotFoundException":
                raise
        time.sleep(1)
    raise AssertionError(f"revision {revision!r} never became readable; last read {seen!r}")


def _document(account: str, arn: str, sid: str, action: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": sid,
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": action,
            "Resource": arn,
        }],
    })


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second PutResourcePolicy right after a successful one is refused as in use and leaves the
    first policy in force; once the update window passes the same second put is accepted.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/rbac-considerations.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-rbp2put-")

    arn = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: _drop(ddb, name), "ResourceNotFoundException"))
    arn_shape = rf"arn:aws[a-z-]*:dynamodb:{re.escape(ctx.region)}:{ctx.account}:table/{re.escape(name)}"
    assert re.fullmatch(arn_shape, arn), f"CreateTable returned TableArn {arn!r}"
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    first = _document(ctx.account, arn, "FirstReads", "dynamodb:GetItem")
    second = _document(ctx.account, arn, "SecondScans", "dynamodb:Scan")
    rev_one = ddb.put_resource_policy(ResourceArn=arn, Policy=first)["RevisionId"]
    assert re.fullmatch(_REVISION, rev_one), f"the first put returned RevisionId {rev_one!r}"

    code, message = _rejection(lambda: ddb.put_resource_policy(ResourceArn=arn, Policy=second))
    assert (
        code == "ResourceInUseException"
        and message.startswith(_PENDING_HEAD)
        and message.endswith(f"update: {name}")
    ), f"a second put right after the first answered {(code, message)!r}"

    held = _policy_at(ddb, arn, rev_one)
    sids = [s["Sid"] for s in json.loads(held["Policy"])["Statement"]]
    assert sids == ["FirstReads"], f"after the refused put the policy carries statements {sids!r}"

    rev_two = _while_in_use(
        lambda: ddb.put_resource_policy(ResourceArn=arn, Policy=second)
    )["RevisionId"]
    assert re.fullmatch(_REVISION, rev_two), f"the second put returned RevisionId {rev_two!r}"
    assert rev_two != rev_one, f"the accepted second put reused revision {rev_one!r}"
    now = _policy_at(ddb, arn, rev_two)
    sids = [s["Sid"] for s in json.loads(now["Policy"])["Statement"]]
    assert sids == ["SecondScans"], f"after the accepted put the policy carries statements {sids!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
