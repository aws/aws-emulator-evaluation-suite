"""start-execution-task-on-a-machine-outside-the-role-grant-rejected-until-granted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-task-on-a-machine-outside-the-role-grant-rejected-until-granted"
GROUP = "nested-executions"
SERVICES = ["iam", "stepfunctions"]

_DENIED_ERROR = "StepFunctions.AWSStepFunctionsException"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_CHILD = {"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}}
# The machine to start comes from the input, so one parent can aim at either child.
_PARENT = {
    "StartAt": "Launch",
    "States": {"Launch": {
        "Type": "Task", "Resource": "arn:aws:states:::states:startExecution",
        "Parameters": {"StateMachineArn.$": "$.target", "Input": {"order.$": "$.order"}},
        "End": True}},
}


def _teardown(undo, *not_found: str):
    """Call ``undo``; only the listed not-found codes mean it was already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _role(ctx, iam, name: str) -> str:
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _grant_start(ctx, iam, role: str, machines: list[str]) -> None:
    """Set the role's one inline policy to StartExecution on exactly ``machines``."""
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:StartExecution", "Resource": machines}]}
    iam.put_role_policy(RoleName=role, PolicyName="start-child", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="start-child"), "NoSuchEntity"))


def _retire(sfn, arn: str) -> None:
    """Delete the machine and wait until it is DELETING or gone, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + 45.0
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
            raise AssertionError(f"state machine still {status!r} after its delete")
        time.sleep(2)


def _machine(ctx, sfn, name: str, role_arn: str, definition: dict) -> str:
    """A STANDARD machine, retried while its just-created role is still refused."""
    delay = 2.0
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(definition),
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
            continue
        ctx.on_cleanup(lambda a=arn: _retire(sfn, a))
        return arn
    raise AssertionError("unreachable")


def _finished(sfn, execution_arn: str) -> dict:
    deadline = time.monotonic() + 120.0
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after 120 s: {execution_arn!r}")
        time.sleep(1)


def _parent_run(sfn, parent: str, target: str, order: str, *, propagating: str) -> dict:
    """Run the parent at ``target``; rerun only while a failure cause still holds ``propagating``,
    the refusal a new role or policy gives until it reaches Step Functions."""
    delay = 2.0
    for attempt in range(8):
        arn = sfn.start_execution(stateMachineArn=parent,
                                  input=json.dumps({"target": target, "order": order}))["executionArn"]
        desc = _finished(sfn, arn)
        if desc["status"] == "SUCCEEDED" or propagating not in (desc.get("cause") or "") or attempt == 7:
            return desc
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _runs_of(sfn, machine: str) -> list[dict]:
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=machine)
    return [e for page in pages for e in page["executions"]]


def _settled_runs(sfn, machine: str, want: int) -> list[dict]:
    """The machine's executions, polled until ``want`` are listed and none is RUNNING."""
    deadline = time.monotonic() + 60.0
    while True:
        runs = _runs_of(sfn, machine)
        if len(runs) >= want and all(r["status"] != "RUNNING" for r in runs):
            return runs
        if time.monotonic() > deadline:
            raise AssertionError(f"expected {want} finished run(s) of {machine!r}; listed {runs!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A states:startExecution Task whose role may start only machine A fails with an access
    denial naming B when aimed at B and starts no run of B; once B is granted, the same input starts B.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    child_role = ctx.unique_name("sim2real-xsvc-child-")
    parent_role = ctx.unique_name("sim2real-xsvc-parent-")
    child_role_arn = _role(ctx, iam, child_role)
    parent_role_arn = _role(ctx, iam, parent_role)

    allowed = _machine(ctx, sfn, ctx.unique_name("sim2real-xsvc-allowed-"), child_role_arn, _CHILD)
    other = _machine(ctx, sfn, ctx.unique_name("sim2real-xsvc-other-"), child_role_arn, _CHILD)
    _grant_start(ctx, iam, parent_role, [allowed])
    parent = _machine(ctx, sfn, ctx.unique_name("sim2real-xsvc-launcher-"), parent_role_arn, _PARENT)

    ok = _parent_run(sfn, parent, allowed, "o-1", propagating="not authorized")
    assert ok["status"] == "SUCCEEDED", (
        f"the parent aimed at the granted machine ended {ok['status']!r}: {ok.get('error')!r} {ok.get('cause')!r}"
    )
    allowed_runs = _settled_runs(sfn, allowed, 1)
    assert [r["executionArn"] for r in allowed_runs] == [json.loads(ok["output"])["ExecutionArn"]], (
        f"the granted machine lists {allowed_runs!r}"
    )

    denied = _finished(sfn, sfn.start_execution(
        stateMachineArn=parent, input=json.dumps({"target": other, "order": "o-2"}))["executionArn"])
    assert denied["status"] == "FAILED", f"the parent aimed at B ended {denied['status']!r}"
    assert denied.get("error") == _DENIED_ERROR, (
        f"the parent failed with error {denied.get('error')!r}, expected {_DENIED_ERROR!r}"
    )
    refusal = f"is not authorized to perform: states:StartExecution on resource: {other} "
    assert refusal in (denied.get("cause") or ""), (
        f"the failure cause does not name the refused start of B: {denied.get('cause')!r}"
    )
    history = sfn.get_execution_history(executionArn=denied["executionArn"])["events"]
    failures = [e["taskFailedEventDetails"] for e in history if e["type"] == "TaskFailed"]
    assert [f.get("error") for f in failures] == [_DENIED_ERROR], (
        f"the history's TaskFailed events were {failures!r}"
    )
    assert "TaskSucceeded" not in {e["type"] for e in history}, "the refused Task also succeeded"
    assert _runs_of(sfn, other) == [], "machine B ran although the role may not start it"

    _grant_start(ctx, iam, parent_role, [allowed, other])
    again = _parent_run(sfn, parent, other, "o-3", propagating=refusal)
    assert again["status"] == "SUCCEEDED", (
        f"after granting B the parent ended {again['status']!r}: {again.get('error')!r} {again.get('cause')!r}"
    )
    other_runs = _settled_runs(sfn, other, 1)
    assert [(r["executionArn"], r["status"]) for r in other_runs] == [
        (json.loads(again["output"])["ExecutionArn"], "SUCCEEDED")], f"machine B lists {other_runs!r}"
    child = sfn.describe_execution(executionArn=other_runs[0]["executionArn"])
    assert json.loads(child["input"]) == {"order": "o-3"}, f"B's run received {child['input']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
