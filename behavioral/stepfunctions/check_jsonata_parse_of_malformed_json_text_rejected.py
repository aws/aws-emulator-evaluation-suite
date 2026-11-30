"""jsonata-parse-of-malformed-json-text-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-parse-of-malformed-json-text-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ROLE_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)

_EXPR = "$parse($states.input.text)"
_TRUNCATED = '{"a":'


def _teardown(undo, *not_found: str):
    """Wrap ``undo()`` so that only ``not_found`` codes are treated as success."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _window(ctx, cap_s: float, floor_s: float = 15.0) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 20.0))


def _retire(ctx, sfn, arn: str) -> None:
    """Delete the state machine and read until it is reported missing."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + _window(ctx, 240.0, 5.0)
    while True:
        try:
            state = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted state machine still present as {state!r}")
        time.sleep(1)


def _setup(ctx, sfn, definition: dict) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-parserole-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ROLE_TRUST, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-parse-")
    # Until IAM propagates the role, Step Functions cannot assume it; there is no state to poll.
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(definition),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=arn: _retire(ctx, sfn, a))
    return arn


def _settle(ctx, sfn, arn: str, text: str) -> tuple[dict, list]:
    """Run one execution on ``text`` to a terminal status; return it and its full history."""
    exe = sfn.start_execution(
        stateMachineArn=arn, name=ctx.unique_name("parse-"), input=json.dumps({"text": text})
    )["executionArn"]
    ctx.on_cleanup(
        _teardown(lambda e=exe: sfn.stop_execution(executionArn=e), "ExecutionDoesNotExist")
    )
    deadline = time.monotonic() + _window(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=exe)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"execution on {text!r} stayed RUNNING past its deadline")
        time.sleep(1)
    events: list = []
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exe)
    for page in pages:
        events.extend(page["events"])
    return desc, events


def _entered(events: list) -> list:
    return [e["stateEnteredEventDetails"]["name"] for e in events if e["type"] == "PassStateEntered"]


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """$parse of truncated JSON text fails the state with States.QueryEvaluationError and enters no
    later state, while its legal neighbours (empty object and array, zero, null, escaped unicode,
    padded text) each deserialize to the documented value.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Decode",
        "States": {
            "Decode": {"Type": "Pass", "Output": {"value": f"{{% {_EXPR} %}}"}, "Next": "After"},
            "After": {"Type": "Pass", "End": True},
        },
    }
    machine = _setup(ctx, sfn, definition)

    neighbours = [
        ('{"a":1}', {"a": 1}),
        ("{}", {}),
        ("[]", []),
        ("0", 0),
        ("null", None),
        ('"\\u00e9\\ud83d\\ude00"', "é😀"),
        (' \n [true, {"k": "中"}] \t', [True, {"k": "中"}]),
    ]
    for text, value in neighbours:
        desc, events = _settle(ctx, sfn, machine, text)
        assert desc["status"] == "SUCCEEDED", (
            f"$parse of {text!r} ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
        )
        got = json.loads(desc["output"])
        # Compared as canonical JSON text so 0, 0.0 and false (and 1 and true) stay distinct.
        assert json.dumps(got, sort_keys=True) == json.dumps({"value": value}, sort_keys=True), (
            f"$parse of {text!r} gave {got!r}, expected {value!r}"
        )
        assert _entered(events) == ["Decode", "After"], (
            f"$parse of {text!r} entered {_entered(events)!r}, expected Decode then After"
        )

    desc, events = _settle(ctx, sfn, machine, _TRUNCATED)
    assert desc["status"] == "FAILED", f"$parse of {_TRUNCATED!r} ended {desc['status']!r}"
    assert desc.get("error") == "States.QueryEvaluationError", (
        f"$parse of {_TRUNCATED!r} failed with {desc.get('error')!r}, expected States.QueryEvaluationError"
    )
    cause = desc.get("cause") or ""
    # The cause is free text; only the failing state and field it names are graded.
    assert "Decode" in cause and "Output/value" in cause, (
        f"the failure cause {cause!r} does not name the state Decode and the field Output/value"
    )
    assert desc.get("output") is None, f"the failed execution carried output {desc.get('output')!r}"
    assert _entered(events) == ["Decode"], (
        f"after the refused $parse the execution entered {_entered(events)!r}, expected only Decode"
    )
    failed = [e["evaluationFailedEventDetails"] for e in events if e["type"] == "EvaluationFailed"]
    assert [(f.get("state"), f.get("location")) for f in failed] == [("Decode", "Output/value")], (
        f"EvaluationFailed events were {failed!r}, expected one for Decode at Output/value"
    )

    # Removed in the body so the role is deleted only after the state machine is gone.
    _retire(ctx, sfn, machine)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
