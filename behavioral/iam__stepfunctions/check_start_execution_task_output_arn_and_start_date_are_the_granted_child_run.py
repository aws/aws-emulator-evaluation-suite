"""start-execution-task-output-arn-and-start-date-are-the-granted-child-run."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-task-output-arn-and-start-date-are-the-granted-child-run"
GROUP = "nested-executions"
SERVICES = ["iam", "stepfunctions"]

_ASSUMED_BY_STATES = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_WORKER = {
    "StartAt": "Pack",
    "States": {"Pack": {"Type": "Pass",
                        "Parameters": {"parcel.$": "$.parcel",
                                       "caller.$": "$.AWS_STEP_FUNCTIONS_STARTED_BY_EXECUTION_ID"},
                        "End": True}},
}


def _teardown(undo, *not_found: str):
    """Run ``undo``; the given not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _states_role(ctx, iam, name: str, inline: dict | None) -> str:
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_ASSUMED_BY_STATES),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="launch", PolicyDocument=json.dumps(inline))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="launch"), "NoSuchEntity"))
    return arn


def _delete_machine(sfn, arn: str) -> None:
    """Delete the machine and wait for DELETING or not-found, so the role it uses outlives it."""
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


def _create_machine(ctx, sfn, name: str, role_arn: str, definition: dict) -> str:
    """CreateStateMachine, retried while the role it passes is not yet accepted."""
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
        ctx.on_cleanup(lambda a=arn: _delete_machine(sfn, a))
        return arn
    raise AssertionError("unreachable")


def _closed(sfn, execution_arn: str) -> dict:
    deadline = time.monotonic() + 120.0
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after 120 s: {execution_arn!r}")
        time.sleep(1)


def _launch(sfn, parent: str, parcel: str) -> dict:
    """Run the parent to its end, again only while its new role or grant has not propagated."""
    delay = 2.0
    for attempt in range(8):
        arn = sfn.start_execution(stateMachineArn=parent,
                                  input=json.dumps({"parcel": parcel}))["executionArn"]
        desc = _closed(sfn, arn)
        if desc["status"] == "SUCCEEDED" or "not authorized" not in (desc.get("cause") or "") \
                or attempt == 7:
            return desc
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _listed_runs(sfn, machine: str) -> list[dict]:
    """The machine's executions, polled until at least one is listed and none is RUNNING."""
    deadline = time.monotonic() + 60.0
    while True:
        pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=machine)
        runs = [e for page in pages for e in page["executions"]]
        if runs and all(r["status"] != "RUNNING" for r in runs):
            return runs
        if time.monotonic() > deadline:
            raise AssertionError(f"no finished run of {machine!r} listed; saw {runs!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A states:startExecution Task under a role granted StartExecution on one machine outputs
    that machine's new run: its ExecutionArn and StartDate are what the child run itself reports.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    worker_name = ctx.unique_name("sim2real-xsvc-worker-")
    worker_role = _states_role(ctx, iam, ctx.unique_name("sim2real-xsvc-worker-"), None)
    worker_arn = _create_machine(ctx, sfn, worker_name, worker_role, _WORKER)
    assert worker_arn.endswith(f":states:{ctx.region}:{ctx.account}:stateMachine:{worker_name}"), (
        f"CreateStateMachine returned {worker_arn!r}, not this account's machine {worker_name!r}"
    )
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:StartExecution", "Resource": worker_arn}]}
    parent_role = _states_role(ctx, iam, ctx.unique_name("sim2real-xsvc-dispatch-"), grant)
    dispatcher = {
        "StartAt": "Dispatch",
        "States": {"Dispatch": {
            "Type": "Task", "Resource": "arn:aws:states:::states:startExecution",
            "Parameters": {"StateMachineArn": worker_arn,
                           "Input": {"parcel.$": "$.parcel",
                                     "AWS_STEP_FUNCTIONS_STARTED_BY_EXECUTION_ID.$": "$$.Execution.Id"}},
            "End": True}},
    }
    parent = _create_machine(ctx, sfn, ctx.unique_name("sim2real-xsvc-dispatch-"), parent_role, dispatcher)

    parcel = ctx.unique_name("parcel-")
    outer = _launch(sfn, parent, parcel)
    assert outer["status"] == "SUCCEEDED", (
        f"the dispatching run ended {outer['status']!r}: {outer.get('error')!r} {outer.get('cause')!r}"
    )
    out = json.loads(outer["output"])
    assert isinstance(out.get("ExecutionArn"), str), f"the Task output carried no ExecutionArn: {out!r}"
    assert isinstance(out.get("StartDate"), int) and not isinstance(out.get("StartDate"), bool), (
        f"the Task output's StartDate is not epoch milliseconds: {out.get('StartDate')!r}"
    )
    prefix = worker_arn.replace(":stateMachine:", ":execution:", 1) + ":"
    assert out["ExecutionArn"].startswith(prefix), (
        f"the output ExecutionArn {out['ExecutionArn']!r} is not a run of the granted machine"
    )

    runs = _listed_runs(sfn, worker_arn)
    assert [r["executionArn"] for r in runs] == [out["ExecutionArn"]], (
        f"the granted machine lists {[r['executionArn'] for r in runs]!r}, not the Task's one run"
    )
    child = _closed(sfn, out["ExecutionArn"])
    assert child["status"] == "SUCCEEDED", f"the child run ended {child['status']!r}"
    assert round(child["startDate"].timestamp() * 1000) == out["StartDate"], (
        f"the child reports startDate {child['startDate'].isoformat()!r}; "
        f"the Task output said {out['StartDate']!r} ms"
    )
    assert json.loads(child["output"]) == {"parcel": parcel, "caller": outer["executionArn"]}, (
        f"the child's output was {child.get('output')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
