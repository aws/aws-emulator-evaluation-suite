"""start-sync-execution-non-ascii-trace-header-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-sync-execution-non-ascii-trace-header-rejected"
GROUP = "sync-execution-validation"
SERVICES = ["stepfunctions"]

_PRINCIPAL = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_ECHO = json.dumps({"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}})
# Two X-Ray style headers that differ in one character: the second spells the label with U+00E9.
_PLAIN = "Root=1-00000000-000000000000000000000abc;Sampled=0;Label=cafe"
_ACCENTED = "Root=1-00000000-000000000000000000000abc;Sampled=0;Label=café"


def _teardown(undo, *not_found: str):
    """Run ``undo()``, raising on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted: status {answer.get('status')!r}")


def _express(sfn, name: str, role_arn: str) -> str:
    """An EXPRESS Pass machine, retried while a fresh role is refused as not assumable."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, definition=_ECHO, roleArn=role_arn, type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _gone(sfn, arn: str) -> None:
    """Delete the machine and wait for not-found before its role is removed."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 300
    pause = 1.0
    while time.monotonic() < deadline:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError("the machine was still described 300 s after its delete")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartSyncExecution holds traceHeader to \\p{ASCII}*: one accented letter is a ValidationException,
    while the same header in plain ASCII runs the Express workflow to completion.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StartSyncExecution.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-sync-th-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_PRINCIPAL),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    machine = _express(sfn, ctx.unique_name("sim2real-sfn-sync-th-"), role_arn)
    ctx.on_cleanup(_teardown(lambda: _gone(sfn, machine), "StateMachineDoesNotExist"))

    body = {"ticket": 41, "note": "plain header"}
    ok = sfn.start_sync_execution(stateMachineArn=machine, input=json.dumps(body), traceHeader=_PLAIN)
    assert ok["status"] == "SUCCEEDED", (
        f"the ASCII-header run ended {ok['status']!r}: {ok.get('error')!r} {ok.get('cause')!r}"
    )
    assert json.loads(ok["output"]) == body, f"the Pass state returned {ok.get('output')!r}, not {body!r}"
    prefix = machine.replace(":stateMachine:", ":express:", 1) + ":"
    assert ok["executionArn"].startswith(prefix) and len(ok["executionArn"]) > len(prefix), (
        f"the sync run's executionArn {ok['executionArn']!r} is not an express execution of the machine"
    )

    got = _refused(lambda: sfn.start_sync_execution(
        stateMachineArn=machine, input=json.dumps(body), traceHeader=_ACCENTED))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{_ACCENTED}' at 'traceHeader' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: \\p{ASCII}*",
    )
    assert got == want, f"a non-ASCII traceHeader was refused with {got!r}, expected {want!r}"

    again = sfn.start_sync_execution(stateMachineArn=machine, input=json.dumps(body), traceHeader=_PLAIN)
    assert again["status"] == "SUCCEEDED" and again["executionArn"] != ok["executionArn"], (
        f"after the refusal the ASCII header ran {again['status']!r}; a new run ARN: "
        f"{again['executionArn'] != ok['executionArn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
