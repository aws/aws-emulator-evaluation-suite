"""confirmed-self-lockout-policy-refuses-the-callers-next-policy-put-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "confirmed-self-lockout-policy-refuses-the-callers-next-policy-put-rejected"
GROUP = "resource-policy"
SERVICES = ["dynamodb"]

# A table's resource policy takes effect some time after the put returns; every wait below
# polls its own condition with backoff inside this bound.
_ENFORCE_BUDGET_S = 600.0
_HOLD_BUDGET_S = 180.0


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead.

    The per-table in-use hold is re-raised so that a caller waiting it out retries.
    """
    try:
        result = fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceInUseException":
            raise
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _while_held(fn, budget_s: float):
    """Run ``fn``, waiting out the per-table ResourceInUseException hold a policy change sets."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"the table stayed in use for {budget_s}s: {exc}") from exc
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _drop_table(ddb, name: str) -> None:
    _while_held(lambda: ddb.delete_table(TableName=name), _HOLD_BUDGET_S)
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


def _policy(arn: str, principal: str, effect: str, actions: list[str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnCaller",
            "Effect": effect,
            "Principal": {"AWS": principal},
            "Action": actions,
            "Resource": arn,
        }],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A confirmed policy that denies the caller PutResourcePolicy is enforced: the caller's next put
    is refused with AccessDeniedException and leaves the policy, DeleteResourcePolicy stays allowed,
    and once the lockout is deleted the identical put is accepted.
    """
    ddb = ctx.client("dynamodb")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    table = ctx.unique_name("sim2real-lockout-")

    created = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    arn = created["TableDescription"]["TableArn"]
    assert arn == f"arn:{arn.split(':')[1]}:dynamodb:{ctx.region}:{ctx.account}:table/{table}", (
        f"CreateTable returned a table ARN of unexpected form: {arn!r}"
    )
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    key = {"pk": {"S": "probe"}}
    ddb.put_item(TableName=table, Item={**key, "v": {"S": "kept"}})
    before = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)
    assert before.get("Item") == {**key, "v": {"S": "kept"}}, (
        f"before any policy the caller's GetItem returned {before.get('Item')!r}"
    )

    # GetItem is denied beside PutResourcePolicy so that its refusal shows the policy is in force.
    lockout = _policy(arn, caller, "Deny", ["dynamodb:PutResourcePolicy", "dynamodb:GetItem"])
    ctx.on_cleanup(_teardown(
        lambda: _while_held(lambda: ddb.delete_resource_policy(ResourceArn=arn), _HOLD_BUDGET_S),
        "PolicyNotFoundException",
    ))
    locked_rev = _revision(ddb.put_resource_policy(
        ResourceArn=arn, Policy=lockout, ConfirmRemoveSelfResourceAccess=True
    ))

    deadline = time.monotonic() + _ENFORCE_BUDGET_S
    pause = 2.0
    while True:
        try:
            ddb.get_item(TableName=table, Key=key, ConsistentRead=True)
        except ClientError as exc:
            got_read = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        assert time.monotonic() < deadline, (
            f"the Deny on dynamodb:GetItem was not enforced within {_ENFORCE_BUDGET_S}s"
        )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    want_read = ("AccessDeniedException", (
        f"User: {caller} is not authorized to perform: dynamodb:GetItem on resource: {arn} "
        "with an explicit deny in a resource-based policy"
    ))
    assert got_read == want_read, f"the denied GetItem answered {got_read!r}, expected {want_read!r}"

    replacement = _policy(arn, caller, "Allow", ["dynamodb:GetItem"])
    got_put = _while_held(
        lambda: _refusal(lambda: ddb.put_resource_policy(
            ResourceArn=arn, Policy=replacement, ConfirmRemoveSelfResourceAccess=True)),
        _HOLD_BUDGET_S,
    )
    want_put = ("AccessDeniedException", (
        f"User: {caller} is not authorized to perform: dynamodb:PutResourcePolicy on resource: "
        f"{arn} with an explicit deny in a resource-based policy"
    ))
    assert got_put == want_put, (
        f"the locked-out caller's PutResourcePolicy answered {got_put!r}, expected {want_put!r}"
    )
    held = ddb.get_resource_policy(ResourceArn=arn)
    assert held["RevisionId"] == locked_rev and json.loads(held["Policy"])["Statement"][0][
        "Effect"] == "Deny", (
        f"the refused put changed the attached policy: revision {held['RevisionId'] == locked_rev}, "
        f"document {held['Policy']!r}"
    )

    _while_held(lambda: ddb.delete_resource_policy(ResourceArn=arn), _HOLD_BUDGET_S)

    # The identical put is retried while the deleted Deny is still in force, then must land.
    deadline = time.monotonic() + _ENFORCE_BUDGET_S
    pause = 2.0
    while True:
        try:
            new_rev = _revision(ddb.put_resource_policy(
                ResourceArn=arn, Policy=replacement, ConfirmRemoveSelfResourceAccess=True
            ))
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "ResourceInUseException"):
                raise
            assert time.monotonic() < deadline, (
                f"PutResourcePolicy stayed refused ({code}) {_ENFORCE_BUDGET_S}s after the "
                "lockout policy was deleted"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    assert new_rev != locked_rev, "the replacement document was given the lockout's RevisionId"
    same = _revision(_while_held(
        lambda: ddb.put_resource_policy(
            ResourceArn=arn, Policy=replacement, ConfirmRemoveSelfResourceAccess=True),
        _HOLD_BUDGET_S,
    ))
    assert same == new_rev, "putting the identical replacement again changed its RevisionId"

    deadline = time.monotonic() + _HOLD_BUDGET_S
    while True:
        try:
            served = ddb.get_resource_policy(ResourceArn=arn)
            if served["RevisionId"] == new_rev:
                break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "PolicyNotFoundException":
                raise
        assert time.monotonic() < deadline, f"revision {new_rev!r} was never served"
        time.sleep(2)
    statement = json.loads(served["Policy"])["Statement"][0]
    assert (statement["Effect"], statement["Action"]) == ("Allow", "dynamodb:GetItem"), (
        f"the accepted replacement policy is served as {statement!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
