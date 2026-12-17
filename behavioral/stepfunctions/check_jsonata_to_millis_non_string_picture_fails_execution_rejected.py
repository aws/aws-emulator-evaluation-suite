"""jsonata-to-millis-non-string-picture-fails-execution-rejected."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-to-millis-non-string-picture-fails-execution-rejected"
GROUP = "jsonata-functions"
SERVICES = ["stepfunctions"]

_EXPR = "$toMillis($states.input.when, $states.input.layout)"
_STATE = "ParseStamp"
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
    role = ctx.unique_name("sim2real-sfn-tomillis-")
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
    name = ctx.unique_name("sim2real-sfn-tomillis-")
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
    """$toMillis fails the execution with States.QueryEvaluationError (T0410, argument 2) when its
    picture is a number or a boolean, while the same timestamp with a string picture is parsed.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    arn = _deploy(ctx)

    when = "30.07.2021"
    good, good_events = _run_once(ctx, arn, {"when": when, "layout": "[D01].[M01].[Y0001]"})
    assert good["status"] == "SUCCEEDED", (
        f"a string picture ended {good['status']!r}: {good.get('error')!r} {good.get('cause')!r}"
    )
    epoch = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
    stamp = datetime.datetime(2021, 7, 30, tzinfo=datetime.timezone.utc)
    want_ms = int((stamp - epoch).total_seconds()) * 1000
    assert json.loads(good["output"]) == want_ms, (
        f"$toMillis({when!r}) with a day-first picture output {good['output']!r}, expected {want_ms}"
    )
    good_types = [e["type"] for e in good_events]
    assert "PassStateExited" in good_types, f"the parsing state never exited: {good_types!r}"

    want_cause = (
        f"An error occurred while executing the state '{_STATE}' (entered at the event id #2). "
        f"The JSONata expression '{_EXPR}' specified for the field 'Output' threw an error during "
        'evaluation. T0410: Argument 2 of function "toMillis" does not match function signature'
    )
    for layout in (20210730, True):
        bad, events = _run_once(ctx, arn, {"when": when, "layout": layout})
        got = (bad["status"], bad.get("error"), bad.get("cause"))
        want = ("FAILED", "States.QueryEvaluationError", want_cause)
        assert got == want, f"picture {layout!r} ended {got!r}, expected {want!r}"
        assert "output" not in bad, f"picture {layout!r} still produced output {bad.get('output')!r}"
        types = [e["type"] for e in events]
        assert "PassStateExited" not in types, f"picture {layout!r} let the state exit: {types!r}"
        assert types[-1] == "ExecutionFailed", f"picture {layout!r} history ended {types[-1]!r}"
        detail = events[-1]["executionFailedEventDetails"]
        assert (detail.get("error"), detail.get("cause")) == want[1:], (
            f"picture {layout!r} failure event carried {detail!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
