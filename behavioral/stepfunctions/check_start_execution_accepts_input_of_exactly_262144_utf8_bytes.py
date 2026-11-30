"""start-execution-accepts-input-of-exactly-262144-utf8-bytes."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-accepts-input-of-exactly-262144-utf8-bytes"
GROUP = "input-limits"
SERVICES = ["stepfunctions"]

_MAX_INPUT_BYTES = 262144
_SEGMENTS = 40
_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")


@tags(
    "axis:happy-path",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
    "cap:c3",
)
def run(ctx) -> None:
    """A Standard StartExecution input of exactly 262144 UTF-8 bytes, mostly multibyte text,
    starts, runs, and is stored and handed to the first state without loss.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StartExecution.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/service-quotas.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _execution_role(ctx)
    definition = {
        "StartAt": "Measure",
        "States": {
            "Measure": {
                "Type": "Pass",
                "Parameters": {
                    "segments.$": "States.ArrayLength($.segments)",
                    "text.$": "$.text",
                },
                "End": True,
            }
        },
    }
    sm_arn = _standard_state_machine(ctx, sfn, definition, role_arn)

    payload = _multibyte_payload(_MAX_INPUT_BYTES)
    sent_bytes = len(payload.encode("utf-8"))
    assert sent_bytes == _MAX_INPUT_BYTES, (
        f"payload is {sent_bytes!r} UTF-8 bytes, expected exactly {_MAX_INPUT_BYTES!r}"
    )
    assert len(payload) < _MAX_INPUT_BYTES - 100000, (
        f"payload has {len(payload)!r} characters; it must be mostly multibyte text"
    )
    sent_text = json.loads(payload)["text"]

    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("sim2real-exact-"), input=payload
    )["executionArn"]
    ctx.on_cleanup(lambda a=exec_arn: _settle_execution(sfn, a))

    final = _wait_terminal(ctx, sfn, exec_arn)
    assert final["status"] == "SUCCEEDED", (
        f"the execution ended {final['status']!r}, expected SUCCEEDED: "
        f"{final.get('error')!r} {final.get('cause')!r}"
    )
    assert final["input"] == payload, (
        f"DescribeExecution returned a {len(final['input'].encode('utf-8'))!r}-byte input that "
        f"differs from the {sent_bytes!r}-byte input sent"
    )
    output = json.loads(final["output"])
    assert output["segments"] == _SEGMENTS, (
        f"the first state counted {output['segments']!r} segments, expected {_SEGMENTS!r}"
    )
    assert output["text"] == sent_text, (
        f"the first state received a {len(output['text'])!r}-character text, "
        f"expected the {len(sent_text)!r}-character text sent"
    )

    started = _started_event(sfn, exec_arn)
    details = started["executionStartedEventDetails"]
    assert details["input"] == payload, (
        f"the ExecutionStarted event holds a {len(details['input'].encode('utf-8'))!r}-byte "
        f"input, expected the {sent_bytes!r}-byte input sent"
    )
    assert details["inputDetails"]["truncated"] is False, (
        f"the ExecutionStarted input is marked truncated: {details['inputDetails']!r}"
    )


def _multibyte_payload(total_bytes: int) -> str:
    """A JSON document of exactly ``total_bytes`` UTF-8 bytes whose text is mostly 3-byte runes."""
    doc = {"segments": [f"seg-{i:03d}" for i in range(_SEGMENTS)], "text": ""}
    room = total_bytes - len(json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode())
    threes, rest = divmod(room, 3)
    doc["text"] = "€" * threes + "é" * (rest // 2) + "a" * (rest % 2)
    return json.dumps(doc, ensure_ascii=False, separators=(",", ":"))


def _execution_role(ctx) -> str:
    """A role Step Functions may assume; a Pass-only workflow needs no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-exact-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Description="sim2real role for a Pass-only state machine",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _standard_state_machine(ctx, sfn, definition, role_arn) -> str:
    """Create the state machine, retrying while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sm-exact-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(definition),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            # IAM propagation of the new role exposes no condition to poll.
            time.sleep(min(2 ** attempt, 15))
            continue
        ctx.on_cleanup(lambda a=arn: _delete_state_machine(sfn, a))
        return arn
    raise AssertionError("CreateStateMachine kept refusing the new role")


def _delete_state_machine(sfn, arn: str) -> None:
    """Delete and wait until it is gone, so its role is removed only afterwards."""
    _teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
              "StateMachineDoesNotExist")()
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
    raise AssertionError("the state machine was still present 300 s after DeleteStateMachine")


def _settle_execution(sfn, exec_arn: str) -> None:
    """Leave the execution terminal: stop it if it still runs, then wait for its end."""
    status = sfn.describe_execution(executionArn=exec_arn)["status"]
    if status == "RUNNING":
        sfn.stop_execution(executionArn=exec_arn, error="Cleanup", cause="check finished")
    deadline = time.monotonic() + 30
    while True:
        if sfn.describe_execution(executionArn=exec_arn)["status"] in _TERMINAL:
            return
        if time.monotonic() > deadline:
            raise AssertionError("the execution was not terminal 30 s after StopExecution")
        time.sleep(1)


def _wait_terminal(ctx, sfn, exec_arn: str) -> dict:
    deadline = time.monotonic() + min(90.0, ctx.time_left() - 30)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution was still {desc['status']!r} at the deadline")
        time.sleep(1)


def _started_event(sfn, exec_arn: str) -> dict:
    events = sfn.get_execution_history(executionArn=exec_arn, maxResults=1)["events"]
    assert events and events[0]["type"] == "ExecutionStarted", (
        f"the first history event is {[e['type'] for e in events]!r}, expected ExecutionStarted"
    )
    return events[0]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
