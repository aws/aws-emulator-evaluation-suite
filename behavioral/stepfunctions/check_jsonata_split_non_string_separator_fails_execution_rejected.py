"""jsonata-split-non-string-separator-fails-execution-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-split-non-string-separator-fails-execution-rejected"
GROUP = "jsonata-functions"
SERVICES = ["stepfunctions"]

_EXPR = "$split($states.input.line, $states.input.sep)"
_STATE = "Explode"
_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_TAGS = [{"key": "sim2real", "value": CHECK}]


def _undo(fn, *gone: str):
    """Run a delete; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _drop_machine(sfn, arn: str) -> None:
    """Delete the state machine, then read until it is gone or DELETING with nothing running."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 30
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # A DELETING machine is removed after its executions end; once none runs, its role is free.
        live = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if status == "DELETING" and not live:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status} with {len(live)} running after 30 s")
        time.sleep(2)


def _drop_role(iam, role: str) -> None:
    iam.delete_role_policy(RoleName=role, PolicyName="deny-all")
    iam.delete_role(RoleName=role)


def _deploy(ctx) -> str:
    """A STANDARD JSONata machine whose one Pass state outputs the expression's value."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-split-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="deny-all", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}],
    }))
    definition = json.dumps({
        "QueryLanguage": "JSONata",
        "StartAt": _STATE,
        "States": {_STATE: {"Type": "Pass", "Output": "{% " + _EXPR + " %}", "End": True}},
    })
    name = ctx.unique_name("sim2real-sfn-split-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD", tags=_TAGS,
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role becomes assumable by the service only after IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_undo(lambda: _drop_machine(sfn, arn), "StateMachineDoesNotExist"))
    shape = rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(name)}"
    assert re.fullmatch(shape, arn), "CreateStateMachine returned an ARN outside the stateMachine form"
    return arn


def _run_once(ctx, arn: str, payload: dict) -> tuple[dict, list]:
    """Start an execution, poll it out of RUNNING and read its full history."""
    sfn = ctx.client("stepfunctions")
    started = sfn.start_execution(stateMachineArn=arn, input=json.dumps(payload))
    exec_arn = started["executionArn"]
    # An unnamed execution is named with a generated UUID under the machine's own name.
    exec_shape = (
        rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:execution:"
        rf"{re.escape(arn.rsplit(':', 1)[1])}:[0-9a-f]{{8}}(?:-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}"
    )
    assert re.fullmatch(exec_shape, exec_arn), (
        f"StartExecution returned {exec_arn!r}, outside the execution ARN form"
    )
    deadline = time.monotonic() + 60
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"execution with input {payload!r} stayed RUNNING for 60 s")
        time.sleep(1)
    events = [
        ev
        for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
        for ev in page["events"]
    ]
    return desc, events


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$split fails the execution with States.QueryEvaluationError for a non-string separator: an
    object breaks the signature (T0410, argument 2), a number leaves the expression undefined,
    while a string separator splits the same text.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    arn = _deploy(ctx)

    line = "north7south7east"
    good, good_events = _run_once(ctx, arn, {"line": line, "sep": "7"})
    assert good["status"] == "SUCCEEDED", (
        f"a string separator ended {good['status']!r}: {good.get('error')!r} {good.get('cause')!r}"
    )
    assert json.loads(good["output"]) == line.split("7"), (
        f"$split({line!r}, '7') output {good['output']!r}, expected {line.split('7')!r}"
    )
    good_types = [e["type"] for e in good_events]
    assert "PassStateExited" in good_types, f"the splitting state never exited: {good_types!r}"

    prefix = (
        f"An error occurred while executing the state '{_STATE}' (entered at the event id #2). "
        f"The JSONata expression '{_EXPR}' specified for the field 'Output' "
    )
    want = {
        "number": ("FAILED", "States.QueryEvaluationError", prefix + "returned nothing (undefined)."),
        "object": ("FAILED", "States.QueryEvaluationError", prefix + "threw an error during "
                   'evaluation. T0410: Argument 2 of function "split" does not match function '
                   "signature"),
    }
    got = {}
    for label, sep in (("number", 7), ("object", {"char": "7"})):
        bad, events = _run_once(ctx, arn, {"line": line, "sep": sep})
        got[label] = (bad["status"], bad.get("error"), bad.get("cause"))
        assert "output" not in bad, f"separator {sep!r} still produced output {bad.get('output')!r}"
        types = [e["type"] for e in events]
        assert "PassStateExited" not in types, f"separator {sep!r} let the state exit: {types!r}"
        assert types[-1] == "ExecutionFailed", f"separator {sep!r} history ended {types[-1]!r}"
        detail = events[-1]["executionFailedEventDetails"]
        assert (detail.get("error"), detail.get("cause")) == got[label][1:], (
            f"separator {sep!r} failure event carried {detail!r}"
        )
    assert got == want, f"non-string separators ended {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
