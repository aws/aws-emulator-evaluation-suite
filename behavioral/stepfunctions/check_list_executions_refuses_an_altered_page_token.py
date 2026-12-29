"""list-executions-refuses-an-altered-page-token."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-executions-refuses-an-altered-page-token"
GROUP = "pagination"
SERVICES = ["stepfunctions"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_DEFINITION = json.dumps({
    "StartAt": "Echo",
    "States": {"Echo": {"Type": "Pass", "End": True}},
})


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _left(ctx) -> float:
    left = ctx.time_left()
    return 900.0 if left is None else left


def _machine(ctx, sfn, name: str, role_arn: str) -> str:
    """CreateStateMachine, retried while the new role is not yet assumable by Step Functions."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=_DEFINITION, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("CreateStateMachine was never attempted")


def _delete_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine; done once it is gone, or DELETING with no execution running."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            if status == "DELETING" and not sfn.list_executions(
                    stateMachineArn=arn, statusFilter="RUNNING")["executions"]:
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status} {budget_s}s after its delete")
        time.sleep(2)


def _all_succeeded(ctx, sfn, machine_arn: str, want: set[str]) -> None:
    """Poll ListExecutions until every execution in ``want`` is listed as SUCCEEDED."""
    deadline = time.monotonic() + max(5.0, min(120.0, _left(ctx) - 60))
    seen: set[str] = set()
    while True:
        page = sfn.list_executions(stateMachineArn=machine_arn, statusFilter="SUCCEEDED")
        seen = {e["executionArn"] for e in page["executions"]}
        if want <= seen:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(want - seen)} of {len(want)} execution(s) never listed as SUCCEEDED"
            )
        time.sleep(2)


def _altered(token: str) -> str:
    """The token with one character in its middle swapped for another base64 character."""
    i = len(token) // 2
    while token[i] in "=":
        i -= 1
    swap = "B" if token[i] != "B" else "C"
    return token[:i] + swap + token[i + 1:]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ListExecutions refuses a nextToken it never issued, its own token with one character
    altered, with InvalidToken, while the issued token pages to the other execution before and after.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_ListExecutions.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-sfn-tok-")

    role = iam.create_role(
        RoleName=base, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda n=base: iam.delete_role(RoleName=n), "NoSuchEntity"))

    machine_arn = _machine(ctx, sfn, base, role["Arn"])
    ctx.on_cleanup(lambda a=machine_arn: _delete_machine(sfn, a, 120.0))
    assert re.fullmatch(
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(base)}",
        machine_arn,
    ), f"CreateStateMachine returned an ARN of unexpected form: {machine_arn!r}"

    started = set()
    for label in ("first", "second"):
        arn = sfn.start_execution(stateMachineArn=machine_arn, name=label)["executionArn"]
        assert arn.endswith(f":{base}:{label}"), f"execution ARN of unexpected form: {arn!r}"
        started.add(arn)
    _all_succeeded(ctx, sfn, machine_arn, started)

    head = sfn.list_executions(stateMachineArn=machine_arn, maxResults=1)
    own = head.get("nextToken")
    assert len(head["executions"]) == 1 and isinstance(own, str) and 1 <= len(own) <= 3096, (
        f"maxResults=1 over two executions gave {len(head['executions'])} item(s) and "
        f"a nextToken of length {len(own) if isinstance(own, str) else own!r}"
    )
    tail = sfn.list_executions(stateMachineArn=machine_arn, maxResults=1, nextToken=own)
    walked = {e["executionArn"] for e in head["executions"] + tail["executions"]}
    assert walked == started, (
        f"the issued token paged to {len(walked)} distinct execution(s), expected both started"
    )

    forged = _altered(own)
    assert forged != own and len(forged) == len(own), "the altered token equals the issued one"
    code, msg = _refusal(lambda: sfn.list_executions(
        stateMachineArn=machine_arn, maxResults=1, nextToken=forged))
    assert (code, msg) == ("InvalidToken", "Invalid Token: 'Invalid token'"), (
        f"an altered nextToken on ListExecutions gave {code!r}: {msg!r}"
    )

    again = sfn.list_executions(stateMachineArn=machine_arn, maxResults=1, nextToken=own)
    assert [e["executionArn"] for e in again["executions"]] == [
        e["executionArn"] for e in tail["executions"]
    ], "the issued token no longer reads the same page after the refused request"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
