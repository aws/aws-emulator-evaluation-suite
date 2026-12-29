"""start-sync-execution-multibyte-input-over-262144-bytes-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-sync-execution-multibyte-input-over-262144-bytes-rejected"
GROUP = "sync-execution-validation"
SERVICES = ["stepfunctions"]

_MAX_BYTES = 262144
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_RELAY = json.dumps({"StartAt": "Relay", "States": {"Relay": {"Type": "Pass", "End": True}}})


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the listed not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _euro_doc(total: int) -> str:
    """A JSON object of exactly ``total`` UTF-8 bytes whose text is three-byte euro signs."""
    shell = len('{"text":""}')
    runes, pad = divmod(total - shell, 3)
    doc = '{"text":"' + "€" * runes + "x" * pad + '"}'
    assert len(doc.encode("utf-8")) == total, f"built {len(doc.encode('utf-8'))} bytes, wanted {total}"
    return doc


def _rejection(call) -> tuple[str, str]:
    """The ``(code, message)`` of the refusal; an accepted call raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the oversized input was accepted: status {answer.get('status')!r}")


def _express_machine(sfn, name: str, role_arn: str) -> str:
    """CreateStateMachine of type EXPRESS, backing off while the role is not yet assumable."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, definition=_RELAY, roleArn=role_arn, type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _delete_and_wait(sfn, arn: str) -> None:
    """DeleteStateMachine, then poll for not-found so the role goes only afterwards."""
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
    raise AssertionError("DescribeStateMachine still answered 300 s after the delete")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartSyncExecution counts its input in UTF-8 bytes: about 87,000 euro signs filling 262144
    bytes run and come back intact, and one byte more is refused although far fewer characters.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StartSyncExecution.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-sync-utf8-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    machine = _express_machine(sfn, ctx.unique_name("sim2real-sfn-sync-utf8-"), role_arn)
    ctx.on_cleanup(_teardown(lambda: _delete_and_wait(sfn, machine), "StateMachineDoesNotExist"))

    at_limit = _euro_doc(_MAX_BYTES)
    over = _euro_doc(_MAX_BYTES + 1)
    assert len(over) < _MAX_BYTES // 2, f"the oversized input is {len(over)} characters long"

    ok = sfn.start_sync_execution(stateMachineArn=machine, input=at_limit)
    assert ok["status"] == "SUCCEEDED", (
        f"the {_MAX_BYTES}-byte run ended {ok['status']!r}: {ok.get('error')!r} {ok.get('cause')!r}"
    )
    assert json.loads(ok["output"]) == json.loads(at_limit), (
        f"the Pass state returned {len(ok.get('output') or '')} characters, not the input it was given"
    )

    got = _rejection(lambda: sfn.start_sync_execution(stateMachineArn=machine, input=over))
    want = (
        "ValidationException",
        "1 validation error detected: Value at 'input' failed to satisfy constraint: Member must "
        f"have size less than or equal to {_MAX_BYTES} bytes in UTF-8 encoding",
    )
    assert got == want, f"a {_MAX_BYTES + 1}-byte input was refused with {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
