"""list-map-runs-lists-the-finished-run-while-the-execution-holds-before-the-next."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-map-runs-lists-the-finished-run-while-the-execution-holds-before-the-next"
GROUP = "pagination"
SERVICES = ["stepfunctions"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _map_state(label: str, nxt: dict) -> dict:
    """A Distributed Map over the input's items whose EXPRESS children only pass them through."""
    return {
        "Type": "Map",
        "Label": label,
        "ItemsPath": "$.items",
        "ResultPath": None,
        "ItemProcessor": {
            "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "EXPRESS"},
            "StartAt": f"Keep-{label}",
            "States": {f"Keep-{label}": {"Type": "Pass", "End": True}},
        },
        **nxt,
    }


def _definition(activity_arn: str) -> str:
    return json.dumps({
        "StartAt": "Before",
        "States": {
            "Before": _map_state("before", {"Next": "Hold"}),
            "Hold": {"Type": "Task", "Resource": activity_arn, "ResultPath": None,
                     "TimeoutSeconds": 600, "Next": "After"},
            "After": _map_state("after", {"End": True}),
        },
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx) -> float:
    left = ctx.time_left()
    return 900.0 if left is None else left


def _role(ctx, iam, name: str, account: str) -> str:
    """An execution role allowed to start and watch the machine's own child executions."""
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    prefix = f"arn:{arn.split(':')[1]}:states:{ctx.region}:{account}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "states:StartExecution",
             "Resource": f"{prefix}:stateMachine:{name}"},
            {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
             "Resource": f"{prefix}:execution:{name}:*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="children", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="children"), "NoSuchEntity"))
    return arn


def _machine(sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine, retried while the new role is not yet assumable by Step Functions."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("CreateStateMachine was never attempted")


def _delete_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine; done once it is gone, or DELETING with no execution running."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            if status == "DELETING" and not sfn.list_executions(
                    stateMachineArn=arn, statusFilter="RUNNING")["executions"]:
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status} {budget_s}s after its delete")
        time.sleep(2)


def _stop_and_wait(sfn, arn: str, budget_s: float) -> None:
    """Stop the execution if it still runs, then wait until it reports a terminal status."""
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)
    deadline = time.monotonic() + budget_s
    while sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING {budget_s}s after StopExecution")
        time.sleep(2)


def _reaches_hold(ctx, sfn, exec_arn: str) -> str:
    """Poll until the execution schedules its activity ("held") or ends (its status)."""
    deadline = time.monotonic() + max(5.0, min(300.0, _left(ctx) - 200))
    while True:
        status = sfn.describe_execution(executionArn=exec_arn)["status"]
        if status != "RUNNING":
            return status
        events = sfn.get_execution_history(
            executionArn=exec_arn, reverseOrder=True, maxResults=20)["events"]
        if any(e["type"] == "ActivityScheduled" for e in events):
            return "held"
        if time.monotonic() > deadline:
            raise AssertionError("execution never scheduled its activity task")
        time.sleep(2)


def _map_run_done(ctx, sfn, map_run_arn: str) -> dict:
    """DescribeMapRun polled until the run leaves RUNNING."""
    deadline = time.monotonic() + max(5.0, min(120.0, _left(ctx) - 120))
    while (got := sfn.describe_map_run(mapRunArn=map_run_arn))["status"] == "RUNNING":
        if time.monotonic() > deadline:
            raise AssertionError("the first Map Run never left RUNNING")
        time.sleep(2)
    return got


def _listed(ctx, sfn, exec_arn: str, want: int, budget_s: float) -> list[dict]:
    """Every Map Run ListMapRuns names for the execution, polled until ``want`` are listed."""
    deadline = time.monotonic() + max(5.0, min(budget_s, _left(ctx) - 120))
    while True:
        runs, token = [], None
        while True:
            kwargs = {"executionArn": exec_arn, "maxResults": 1}
            if token:
                kwargs["nextToken"] = token
            page = sfn.list_map_runs(**kwargs)
            runs.extend(page["mapRuns"])
            token = page.get("nextToken")
            if not token or len(runs) > want:
                break
        if len(runs) >= want or time.monotonic() > deadline:
            return runs
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListMapRuns lists a finished Map Run while its execution waits on an activity before the
    next Map, then both once released, the second starting no earlier than the first stopped.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_ListMapRuns.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-examine-map-run.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-lmr-")

    activity_arn = sfn.create_activity(
        name=name, tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_teardown(
        lambda a=activity_arn: sfn.delete_activity(activityArn=a), "ActivityDoesNotExist"))
    assert re.fullmatch(
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:activity:{re.escape(name)}",
        activity_arn,
    ), f"CreateActivity returned an ARN of unexpected form: {activity_arn!r}"

    role_arn = _role(ctx, iam, name, ctx.account)
    # IAM reports no moment an inline policy takes effect; the child start below needs it.
    time.sleep(10)  # fixed-wait: IAM propagation of the execution role's inline policy
    machine_arn = _machine(sfn, name, _definition(activity_arn), role_arn)
    ctx.on_cleanup(lambda a=machine_arn: _delete_machine(sfn, a, 120.0))
    assert re.fullmatch(
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(name)}",
        machine_arn,
    ), f"CreateStateMachine returned an ARN of unexpected form: {machine_arn!r}"

    # A child start refused while the role's policy propagates fails that attempt's execution.
    outcome, exec_arn = "", ""
    for attempt in range(3):
        exec_arn = sfn.start_execution(
            stateMachineArn=machine_arn, name=f"held-{attempt}",
            input=json.dumps({"items": [{"n": 1}, {"n": 2}]}),
        )["executionArn"]
        ctx.on_cleanup(_teardown(lambda a=exec_arn: _stop_and_wait(sfn, a, 120.0),
                                 "ExecutionDoesNotExist"))
        assert exec_arn.endswith(f":execution:{name}:held-{attempt}"), (
            f"execution ARN of unexpected form: {exec_arn!r}"
        )
        outcome = _reaches_hold(ctx, sfn, exec_arn)
        if outcome != "FAILED":
            break
        time.sleep(2 * (attempt + 1))  # backs off while the role's policy propagates
    assert outcome == "held", f"execution ended {outcome!r} before reaching its activity"

    task = sfn.get_activity_task(activityArn=activity_arn, workerName="sim2real-worker")
    token = task.get("taskToken")
    assert isinstance(token, str) and token, "GetActivityTask handed out no task token"

    first = _listed(ctx, sfn, exec_arn, 1, 60.0)
    assert len(first) == 1, (
        f"while held between the Maps, ListMapRuns listed {len(first)} run(s), expected 1"
    )
    before = first[0]
    assert before["executionArn"] == exec_arn, "the listed Map Run names another execution"
    assert re.fullmatch(
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:mapRun:"
        rf"{re.escape(name)}/before:[0-9a-f-]+", before["mapRunArn"],
    ), f"the first Map Run's ARN does not name the 'before' label: {before['mapRunArn']!r}"
    held_status = _map_run_done(ctx, sfn, before["mapRunArn"])
    assert held_status["status"] == "SUCCEEDED", (
        f"the Map that preceded the hold reads {held_status['status']!r}, expected SUCCEEDED"
    )
    assert held_status["itemCounts"]["succeeded"] == 2, (
        f"the first Map Run counts {held_status['itemCounts']!r}, expected 2 succeeded items"
    )

    sfn.send_task_success(taskToken=token, output="{}")
    deadline = time.monotonic() + max(5.0, min(300.0, _left(ctx) - 120))
    while (status := sfn.describe_execution(executionArn=exec_arn)["status"]) == "RUNNING":
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING after its activity succeeded")
        time.sleep(2)
    assert status == "SUCCEEDED", f"execution ended {status!r} after the second Map"

    both = _listed(ctx, sfn, exec_arn, 2, 60.0)
    arns = [r["mapRunArn"] for r in both]
    assert len(arns) == 2 and len(set(arns)) == 2, (
        f"after the second Map, ListMapRuns walked {len(arns)} run(s), {len(set(arns))} distinct"
    )
    assert before["mapRunArn"] in arns, "the first Map Run dropped out of the listing"
    after = next(r for r in both if r["mapRunArn"] != before["mapRunArn"])
    assert f":mapRun:{name}/after:" in after["mapRunArn"], (
        f"the new Map Run's ARN does not name the 'after' label: {after['mapRunArn']!r}"
    )
    listed_before = next(r for r in both if r["mapRunArn"] == before["mapRunArn"])
    assert "stopDate" in listed_before and listed_before["stopDate"] <= after["startDate"], (
        f"the second Map Run started at {after['startDate']!r}, before the first stopped at "
        f"{listed_before.get('stopDate')!r}"
    )
    assert all(r["executionArn"] == exec_arn and r["stateMachineArn"].startswith(machine_arn)
               for r in both), f"a listed Map Run names another execution or machine: {both!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
