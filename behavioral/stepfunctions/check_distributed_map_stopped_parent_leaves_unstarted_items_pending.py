"""distributed-map-stopped-parent-leaves-unstarted-items-pending."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distributed-map-stopped-parent-leaves-unstarted-items-pending"
GROUP = "distributed_map"
SERVICES = ["stepfunctions"]

_WORDS = ["alder", "birch", "cedar", "dogwood"]
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _machine(hold_path: str) -> dict:
    """One distributed Map, one child at a time; each child holds for the seconds it is handed."""
    return {
        "StartAt": "EachWord",
        "States": {
            "EachWord": {
                "Type": "Map",
                "ItemsPath": "$.words",
                "MaxConcurrency": 1,
                "ItemSelector": {"word.$": "$$.Map.Item.Value", "hold.$": hold_path},
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                    "StartAt": "Hold",
                    "States": {
                        "Hold": {"Type": "Wait", "SecondsPath": "$.hold", "Next": "Echo"},
                        "Echo": {"Type": "Pass", "End": True},
                    },
                },
                "End": True,
            }
        },
    }


def _role(ctx, iam, name: str, sm_name: str) -> tuple[str, str]:
    """A role Step Functions assumes to start, read and stop this machine's child executions."""
    tag = [{"Key": "sim2real", "Value": CHECK}]
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST), Tags=tag)[
        "Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    prefix = f"arn:{partition}:states:{ctx.region}:{ctx.account}"
    sm_arn = f"{prefix}:stateMachine:{sm_name}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "states:StartExecution", "Resource": sm_arn},
            {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
             "Resource": f"{prefix}:execution:{sm_name}:*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="run-children", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="run-children"), "NoSuchEntity"))
    # fixed-wait: IAM exposes no signal that a new role is assumable; the runs below still retry.
    time.sleep(10)
    return arn, sm_arn


def _create_machine(sfn, name: str, role_arn: str) -> str:
    """CreateStateMachine, retried only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(_machine("$.hold")),
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _settle(sfn, execution_arn: str) -> None:
    """Stop an execution if it is still running and wait until its Map Runs are terminal."""
    try:
        sfn.stop_execution(executionArn=execution_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ExecutionDoesNotExist":
            raise
    runs = sfn.list_map_runs(executionArn=execution_arn)["mapRuns"]
    for run in runs:
        _wait_for(lambda a=run["mapRunArn"]: sfn.describe_map_run(mapRunArn=a)["status"],
                  lambda s: s != "RUNNING", "a terminal Map Run status", 120)


def _map_run_arn(sfn, execution_arn: str) -> str:
    runs = _wait_for(lambda: sfn.list_map_runs(executionArn=execution_arn)["mapRuns"],
                     lambda r: len(r) == 1, "one Map Run listed for the execution", 60)
    return runs[0]["mapRunArn"]


def _run_control(ctx, sfn, sm_arn: str):
    """Run the no-hold input to its end, re-running only while the new role is not yet usable."""
    for attempt in range(6):
        arn = sfn.start_execution(stateMachineArn=sm_arn,
                                  input=json.dumps({"words": _WORDS, "hold": 0}))["executionArn"]
        ctx.on_cleanup(lambda a=arn: _settle(sfn, a))
        desc = _wait_for(lambda a=arn: sfn.describe_execution(executionArn=a),
                         lambda d: d["status"] != "RUNNING", "the control execution's end", 240)
        cause = desc.get("cause") or ""
        if desc["status"] != "FAILED" or not ("assume" in cause or "authorized" in cause):
            return arn, desc
        time.sleep(min(2 ** attempt, 10))
    return arn, desc


def _held_state(sfn, execution_arn: str):
    """(execution, Map Run ARN or None, running item count) for an execution just started."""
    desc = sfn.describe_execution(executionArn=execution_arn)
    runs = sfn.list_map_runs(executionArn=execution_arn)["mapRuns"]
    if not runs:
        return desc, None, 0
    mr = runs[0]["mapRunArn"]
    return desc, mr, sfn.describe_map_run(mapRunArn=mr)["itemCounts"]["running"]


def _start_held(ctx, sfn, sm_arn: str):
    """Start the holding input until one item runs, re-running only on a role not yet usable."""
    for attempt in range(6):
        arn = sfn.start_execution(stateMachineArn=sm_arn,
                                  input=json.dumps({"words": _WORDS, "hold": 600}))["executionArn"]
        ctx.on_cleanup(lambda a=arn: _settle(sfn, a))
        state = _wait_for(lambda a=arn: _held_state(sfn, a),
                          lambda v: v[0]["status"] != "RUNNING" or v[2] == 1,
                          "one item running in the held Map Run", 120)
        cause = state[0].get("cause") or ""
        if state[0]["status"] == "RUNNING" or not ("assume" in cause or "authorized" in cause):
            assert state[0]["status"] == "RUNNING", (
                f"the held execution ended {state[0]['status']!r} before it was stopped: {cause!r}")
            return arn, state[1]
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"the held execution never ran an item; last cause {cause!r}")


def _delete_machine(sfn, arn: str, budget_s: float = 50) -> None:
    """Delete the state machine and wait until a read no longer finds it, before its role goes."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still readable with status {status!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Stopping the parent while one child holds leaves the never-started items Pending and the
    started one Aborted; with no hold, the same machine processes every item to Succeeded.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-examine-map-run.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    sm_name = ctx.unique_name("sim2real-dmap-stop-")
    role_arn, sm_arn = _role(ctx, iam, ctx.unique_name("sim2real-dmap-stop-"), sm_name)
    created = _create_machine(sfn, sm_name, role_arn)
    ctx.on_cleanup(lambda a=created: _delete_machine(sfn, a))
    assert created == sm_arn, f"state machine ARN was {created!r}, expected {sm_arn!r}"

    # Positive control: no hold, so every item runs to completion.
    ok, ok_desc = _run_control(ctx, sfn, created)
    assert ok_desc["status"] == "SUCCEEDED", (
        f"control execution ended {ok_desc['status']!r}: {ok_desc.get('cause')!r}")
    assert [c["word"] for c in json.loads(ok_desc["output"])] == _WORDS, (
        f"control output was {ok_desc['output']!r}, expected one result per word in order")
    ok_counts = sfn.describe_map_run(mapRunArn=_map_run_arn(sfn, ok))["itemCounts"]
    assert (ok_counts["succeeded"], ok_counts["pending"], ok_counts["aborted"]) == (
        len(_WORDS), 0, 0), f"control Map Run item counts were {ok_counts!r}"

    # The one change: the first child holds, and the parent is stopped while it does.
    held, map_run = _start_held(ctx, sfn, created)
    sfn.stop_execution(executionArn=held, error="Operator.Stop", cause="stopped mid-run")

    stopped = _wait_for(lambda: sfn.describe_execution(executionArn=held),
                        lambda d: d["status"] != "RUNNING", "the stopped execution's end", 60)
    assert stopped["status"] == "ABORTED", f"stopped parent ended {stopped['status']!r}"
    assert (stopped.get("error"), stopped.get("cause")) == ("Operator.Stop", "stopped mid-run"), (
        f"stopped parent recorded error {stopped.get('error')!r} and cause "
        f"{stopped.get('cause')!r}, expected the values passed to StopExecution")
    final = _wait_for(lambda: sfn.describe_map_run(mapRunArn=map_run),
                      lambda d: d["status"] != "RUNNING" and d["itemCounts"]["running"] == 0,
                      "a terminal held Map Run with nothing running", 120)
    assert final["status"] == "ABORTED", f"held Map Run ended {final['status']!r}"
    counts = final["itemCounts"]
    got = {k: counts[k] for k in ("pending", "running", "succeeded", "failed", "timedOut",
                                  "aborted")}
    want = {"pending": len(_WORDS) - 1, "running": 0, "succeeded": 0, "failed": 0,
            "timedOut": 0, "aborted": 1}
    assert got == want, f"held Map Run item counts were {got!r}, expected {want!r}"

    children = [e for page in sfn.get_paginator("list_executions").paginate(mapRunArn=map_run)
                for e in page["executions"]]
    assert [c["status"] for c in children] == ["ABORTED"], (
        f"the held Map Run listed child statuses {[c['status'] for c in children]!r}, "
        f"expected exactly one ABORTED child")
    child_input = json.loads(sfn.describe_execution(
        executionArn=children[0]["executionArn"])["input"])
    assert child_input == {"word": _WORDS[0], "hold": 600}, (
        f"the aborted child's input was {child_input!r}, expected the first word with hold 600")

    # A state machine whose executions ran a distributed Map deletes in the background; its role
    # stays until a read no longer finds it.
    _delete_machine(sfn, created, budget_s=240)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
