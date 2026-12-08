"""delete-resource-policy-right-after-put-refused-until-the-hold-lapses."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-resource-policy-right-after-put-refused-until-the-hold-lapses"
GROUP = "resource-policy"
SERVICES = ["dynamodb"]

# The documented hold after a successful PutResourcePolicy is 15 s; the bound leaves headroom.
_HOLD_BOUND_S = 75.0


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, yet it returned {answer!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete the table, waiting out a pending policy change, then wait until it is gone."""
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
            time.sleep(min(2 ** attempt, 8))
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _put_policy(ddb, arn: str, document: str) -> str:
    """PutResourcePolicy, retried while the freshly active table still reports itself in use."""
    for attempt in range(10):
        try:
            return ddb.put_resource_policy(ResourceArn=arn, Policy=document)["RevisionId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _poll(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s:.0f}s; last read {value!r}")
        time.sleep(1.5)


def _policy_state(ddb, arn: str):
    try:
        got = ddb.get_resource_policy(ResourceArn=arn)
        return ("present", got.get("RevisionId"), got.get("Policy"))
    except ClientError as exc:
        err = exc.response["Error"]
        return ("absent", err["Code"], err.get("Message", ""))


def _fixed_text(message: str) -> str:
    """The message up to its final ': ', where AWS appends the resource the request named."""
    head, sep, tail = message.rpartition(": ")
    assert sep and tail, f"the message {message!r} carries no trailing resource name"
    return head


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DeleteResourcePolicy sent right after a successful PutResourcePolicy is refused and the
    policy stays attached; once the per-table hold lapses the same delete succeeds and the policy
    is gone.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-rbphold-")

    created = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    arn = created["TableDescription"]["TableArn"]
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    document = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnAccountReads",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "dynamodb:GetItem",
            "Resource": arn,
        }],
    })
    revision = _put_policy(ddb, arn, document)

    code, message = _refusal(lambda: ddb.delete_resource_policy(ResourceArn=arn))
    got = (code, _fixed_text(message))
    expected = (
        "ResourceInUseException",
        "Attempt to change a resource which is still in use: Table is pending previous "
        "resource-based policy update",
    )
    assert got == expected, f"an immediate delete after the put answered {got!r}, expected {expected!r}"

    held = _poll(
        lambda: _policy_state(ddb, arn),
        lambda s: s[0] == "present" and s[1] == revision,
        60.0,
        "the put policy becoming readable after the refused delete",
    )
    statement = json.loads(held[2])["Statement"][0]
    assert statement.get("Sid") == "OwnAccountReads", (
        f"the refused delete left a policy whose first statement is {statement!r}"
    )

    deadline = time.monotonic() + _HOLD_BOUND_S
    while True:
        try:
            removed = ddb.delete_resource_policy(ResourceArn=arn)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"DeleteResourcePolicy was still refused {_HOLD_BOUND_S:.0f}s after the put: "
                    f"{exc.response['Error']!r}"
                ) from exc
            time.sleep(2)
    assert removed.get("RevisionId") == revision, (
        f"the delete reported revision {removed.get('RevisionId')!r}, expected the put's {revision!r}"
    )

    gone = _poll(
        lambda: _policy_state(ddb, arn),
        lambda s: s[0] == "absent",
        60.0,
        "the deleted policy disappearing",
    )
    after = (gone[1], _fixed_text(gone[2]))
    want_gone = (
        "PolicyNotFoundException",
        "Resource-based policy not found for the provided ResourceArn",
    )
    assert after == want_gone, f"GetResourcePolicy after the delete answered {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
