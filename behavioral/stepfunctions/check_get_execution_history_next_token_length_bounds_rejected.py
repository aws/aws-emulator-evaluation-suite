"""get-execution-history-next-token-length-bounds-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-execution-history-next-token-length-bounds-rejected"
GROUP = "negative-classes"
SERVICES = ["stepfunctions"]

_TOKEN_MAX = 1024
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
# Four Pass states give the history enough events to need several one-event pages.
_DEFINITION = {
    "StartAt": "First",
    "States": {
        "First": {"Type": "Pass", "Result": {"leg": 1}, "Next": "Second"},
        "Second": {"Type": "Pass", "Result": {"leg": 2}, "Next": "Third"},
        "Third": {"Type": "Pass", "Result": {"leg": 3}, "Next": "Fourth"},
        "Fourth": {"Type": "Pass", "Result": {"leg": 4}, "End": True},
    },
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _make_role(iam, name: str) -> str:
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    return arn


def _create_machine(sfn, name: str, role_arn: str) -> str:
    """Create the machine, retrying only while the new role is not yet assumable by the service."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(_DEFINITION),
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 15.0)
    raise AssertionError("unreachable")


def _delete_machine(sfn, arn: str) -> None:
    """Delete the idle machine and wait until it reads DELETING or is gone, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(15):
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("state machine neither DELETING nor gone after DeleteStateMachine")


def _wait_terminal(sfn, execution_arn: str) -> dict:
    for _ in range(25):
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        time.sleep(2)
    raise AssertionError("execution still RUNNING after polling")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """GetExecutionHistory pages with the token it returned, refuses a nextToken of 1025 characters
    or none at length validation, and answers a 1024-character forged token as an invalid token.
    """
    sfn = ctx.client("stepfunctions")
    raw = ctx.client("stepfunctions", config=Config(parameter_validation=False))
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-sfn-hist-")
    role_arn = _make_role(iam, role_name)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    machine_arn = _create_machine(sfn, ctx.unique_name("sim2real-sfn-hist-"), role_arn)
    ctx.on_cleanup(_teardown(lambda: _delete_machine(sfn, machine_arn), "StateMachineDoesNotExist"))

    execution_arn = sfn.start_execution(stateMachineArn=machine_arn, input="{}")["executionArn"]
    final = _wait_terminal(sfn, execution_arn)
    assert final["status"] == "SUCCEEDED", f"execution ended {final['status']!r}, expected SUCCEEDED"
    assert json.loads(final["output"]) == {"leg": 4}, f"execution output was {final['output']!r}"

    # Positive control: the service-issued token is within bounds and yields the next page.
    first = sfn.get_execution_history(executionArn=execution_arn, maxResults=1)
    token = first.get("nextToken")
    assert token, f"a one-event page of a multi-state history carried no nextToken: {first!r}"
    assert 1 <= len(token) <= _TOKEN_MAX, f"issued nextToken has {len(token)} characters"
    second = sfn.get_execution_history(executionArn=execution_arn, maxResults=1, nextToken=token)
    assert len(first["events"]) == 1 and len(second["events"]) == 1, (
        f"pages held {len(first['events'])} and {len(second['events'])} events, expected 1 each"
    )
    assert first["events"][0]["type"] == "ExecutionStarted", (
        f"first page event was {first['events'][0]['type']!r}, expected ExecutionStarted"
    )
    assert second["events"][0]["id"] == first["events"][0]["id"] + 1, (
        f"second page event id {second['events'][0]['id']!r} does not follow "
        f"{first['events'][0]['id']!r}"
    )

    too_long = "A" * (_TOKEN_MAX + 1)
    got = _refusal(lambda: raw.get_execution_history(executionArn=execution_arn, nextToken=too_long))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'nextToken' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_TOKEN_MAX}",
    ), f"a {_TOKEN_MAX + 1}-character nextToken was answered {got!r}"

    got = _refusal(lambda: raw.get_execution_history(executionArn=execution_arn, nextToken=""))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '' at 'nextToken' failed to satisfy "
        "constraint: Member must have length greater than or equal to 1",
    ), f"an empty nextToken was answered {got!r}"

    # At the length limit the request passes validation and the token itself is judged.
    at_limit = "A" * _TOKEN_MAX
    got = _refusal(lambda: raw.get_execution_history(executionArn=execution_arn, nextToken=at_limit))
    assert got == ("InvalidToken", "Invalid Token"), (
        f"a forged {_TOKEN_MAX}-character nextToken was answered {got!r}"
    )

    # The refusals consumed nothing: a fresh full read still sees the whole history.
    full = sfn.get_execution_history(executionArn=execution_arn, maxResults=1000)
    types = [e["type"] for e in full["events"]]
    assert types[0] == "ExecutionStarted" and types[-1] == "ExecutionSucceeded", (
        f"full history ran {types[0]!r}..{types[-1]!r}"
    )
    assert types.count("PassStateExited") == 4, f"history held {types.count('PassStateExited')} PassStateExited"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
