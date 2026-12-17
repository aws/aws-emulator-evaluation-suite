"""sync-parameters-context-path-absent-from-execution-input-fails-states-runtime."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sync-parameters-context-path-absent-from-execution-input-fails-states-runtime"
GROUP = "express_workflows"
SERVICES = ["stepfunctions"]

_CONTEXT_PATH = "$$.Execution.Input.ticket"
_STATE_TICKET = "minted-by-the-first-state"
_ISO_UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _machine_definition() -> str:
    """Stamp replaces the effective input with its own ticket; Lookup reads the run's input."""
    return json.dumps(
        {
            "StartAt": "Stamp",
            "States": {
                "Stamp": {
                    "Type": "Pass",
                    "Result": {"ticket": _STATE_TICKET},
                    "Next": "Lookup",
                },
                "Lookup": {
                    "Type": "Pass",
                    "Parameters": {"fromRun.$": _CONTEXT_PATH, "fromState.$": "$.ticket"},
                    "End": True,
                },
            },
        }
    )


def _make_role(ctx) -> tuple[str, str]:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-sfnctxpath-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Description="sim2real role for an Express machine of Pass states",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(
        _teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity")
    )
    return role_name, role_arn


def _remove_machine(sfn, arn: str) -> None:
    """Delete the machine, then wait until it reads DELETING or gone before its role goes."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    # Every run here was synchronous and has ended, so a DELETING machine uses its role no more.
    deadline = time.monotonic() + 40.0
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine still reads {status!r} 40s after its delete")
        time.sleep(2.0)


def _make_machine(ctx, role_arn: str) -> str:
    """Create the Express machine, retrying only while the new role is not yet assumable."""
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-sfnctxpath-")
    pause = 2.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=_machine_definition(),
                roleArn=role_arn,
                type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
            continue
        ctx.on_cleanup(lambda a=arn: _remove_machine(sfn, a))
        return arn
    raise AssertionError("unreachable: the create loop either returns or raises")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A Parameters path into $$.Execution.Input reads the run's original input, not $: a field
    only the effective input holds fails the sync run with States.Runtime and no output, and
    the cause quotes the context object the path was evaluated against.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-contextobject.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StartSyncExecution.html
    """
    sfn = ctx.client("stepfunctions")
    _, role_arn = _make_role(ctx)
    machine_arn = _make_machine(ctx, role_arn)

    # Control: the run's input carries the ticket, so both paths resolve, each to its own source.
    run_ticket = "carried-by-the-run-input"
    ok = sfn.start_sync_execution(
        stateMachineArn=machine_arn, input=json.dumps({"ticket": run_ticket})
    )
    assert ok["status"] == "SUCCEEDED", (
        f"with the ticket in the run's input the run must succeed; got status "
        f"{ok['status']!r}, error {ok.get('error')!r}, cause {ok.get('cause')!r}"
    )
    assert json.loads(ok["output"]) == {"fromRun": run_ticket, "fromState": _STATE_TICKET}, (
        f"$$.Execution.Input.ticket must read the run's input and $.ticket the first state's "
        f"result; got output {ok['output']!r}"
    )

    # Subject: the effective input still holds a ticket, but the run's original input has none.
    run_input = json.dumps({"other": "no ticket here"})
    run_name = ctx.unique_name("sim2real-sfnctxrun-")
    try:
        bad = sfn.start_sync_execution(
            stateMachineArn=machine_arn, name=run_name, input=run_input
        )
    except ClientError as exc:
        err = exc.response["Error"]
        raise AssertionError(
            "an unresolved context path must fail the run inside a 200 response, not refuse the "
            f"request; it raised {err.get('Code')!r}: {err.get('Message')!r}"
        ) from exc
    assert bad["status"] == "FAILED", (
        f"a context path absent from the run's input must fail the run even though $.ticket "
        f"exists; got status {bad['status']!r}, output {bad.get('output')!r}"
    )
    assert bad.get("error") == "States.Runtime", (
        f"the failed run must carry error 'States.Runtime'; got {bad.get('error')!r}"
    )
    prefix = (
        "An error occurred while executing the state 'Lookup' (entered at the event id #4). "
        f"The JSONPath '{_CONTEXT_PATH}' specified for the field 'fromRun.$' could not be found "
        "in the input '"
    )
    cause = bad.get("cause") or ""
    assert cause.startswith(prefix) and cause.endswith("'"), (
        f"expected a cause of the form {prefix!r}<context object>'; got {cause!r}"
    )
    # The quoted document is the context object the path was evaluated against, not $.
    searched = json.loads(cause[len(prefix):-1])
    stamps = {
        "Execution.StartTime": searched.get("Execution", {}).get("StartTime"),
        "State.EnteredTime": searched.get("State", {}).get("EnteredTime"),
    }
    for where, stamp in stamps.items():
        assert isinstance(stamp, str) and _ISO_UTC.fullmatch(stamp), (
            f"the context object's {where} must be an ISO 8601 UTC time; got {stamp!r}"
        )
    expected_context = {
        "Execution": {
            "Id": bad["executionArn"],
            "Input": json.loads(run_input),
            "Name": run_name,
            "RoleArn": role_arn,
            "StartTime": stamps["Execution.StartTime"],
        },
        "StateMachine": {"Id": machine_arn, "Name": machine_arn.rsplit(":", 1)[1]},
        "State": {"Name": "Lookup", "EnteredTime": stamps["State.EnteredTime"]},
    }
    assert searched == expected_context, (
        f"the cause must quote the run's context object {expected_context!r}; got {searched!r}"
    )
    assert "output" not in bad, (
        f"a FAILED sync run carries no output; got output {bad.get('output')!r}"
    )
    assert bad.get("input") == run_input, (
        f"the failed run must echo its own input; got {bad.get('input')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
