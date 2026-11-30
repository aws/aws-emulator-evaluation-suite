"""map-run-listed-at-start-agrees-with-describe-and-history."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-run-listed-at-start-agrees-with-describe-and-history"
GROUP = "consistency"
SERVICES = ["stepfunctions"]

_STAGES = ("Sweep",)


def _gone(fn, *codes: str):
    """A cleanup running ``fn``; only the resource's own not-found codes count as already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _definition() -> str:
    """One Distributed Map state over a two-item list."""
    states = {}
    for i, label in enumerate(_STAGES):
        states[label] = {
            "Type": "Map",
            "Label": label,
            "ItemsPath": "$.items",
            "ResultPath": None,
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "EXPRESS"},
                "StartAt": f"Echo{label}",
                "States": {f"Echo{label}": {"Type": "Pass", "End": True}},
            },
        }
        if i + 1 < len(_STAGES):
            states[label]["Next"] = _STAGES[i + 1]
        else:
            states[label]["End"] = True
    return json.dumps({"StartAt": _STAGES[0], "States": states})


def _role(ctx, iam, machine_name: str) -> str:
    """An execution role that may start this machine's child workflows."""
    role_name = ctx.unique_name("sim2real-lmr-raw-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    base = f"arn:{partition}:states:{ctx.region}:{ctx.account}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "states:StartExecution",
             "Resource": f"{base}:stateMachine:{machine_name}"},
            {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
             "Resource": f"{base}:execution:{machine_name}:*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="children",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="children"), "NoSuchEntity"))
    return arn


def _delete_machine(sfn, arn: str, budget_s: float = 45.0) -> None:
    """Delete the machine and wait until it is gone or reported DELETING; its executions are
    terminal by then, so nothing assumes its role afterwards."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status!r} {budget_s:.0f} s after its delete")
        time.sleep(2)


def _halt(sfn, arn: str) -> None:
    """Stop the execution if it is still running and wait until it is terminal or gone."""
    deadline = time.monotonic() + 40
    while True:
        try:
            if sfn.describe_execution(executionArn=arn)["status"] != "RUNNING":
                return
            sfn.stop_execution(executionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ExecutionDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING 40 s after StopExecution")
        time.sleep(2)


def _create_machine(sfn, name: str, role_arn: str) -> str:
    """CreateStateMachine, retried a bounded number of times while the new role propagates."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, definition=_definition(), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 * 2 ** attempt, 15))
    raise AssertionError("unreachable")


def _poll(read, done, what: str, budget_s: float):
    """``read()`` until ``done`` holds for it; raises naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f} s; last read {got!r}")
        time.sleep(2)


def _history(sfn, exec_arn: str) -> list:
    """Every history event of the execution, across pages."""
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [e for page in pages for e in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The Map Run an execution starts is listed by ListMapRuns for that execution, and once the
    run ends the listed entry carries the same ARN, start and stop dates that DescribeMapRun and
    the execution history's MapRunStarted event report.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_ListMapRuns.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lmr-raw-")
    role_arn = _role(ctx, iam, name)
    # IAM exposes no signal that a new inline policy is in force; the execution retry covers the rest.
    time.sleep(15)  # fixed-wait: IAM propagation of the execution role's inline policy
    machine_arn = _create_machine(sfn, name, role_arn)
    ctx.on_cleanup(lambda: _delete_machine(sfn, machine_arn))

    budget = min(180.0, max(30.0, (ctx.time_left() or 300.0) - 90.0))
    final = None
    for _ in range(4):
        exec_arn = sfn.start_execution(
            stateMachineArn=machine_arn, name=ctx.unique_name("run-"),
            input=json.dumps({"items": ["left", "right"]}),
        )["executionArn"]
        ctx.on_cleanup(lambda a=exec_arn: _halt(sfn, a))
        listed = _poll(lambda a=exec_arn: sfn.list_map_runs(executionArn=a)["mapRuns"],
                       bool, "a listed Map Run", budget)
        final = _poll(lambda a=exec_arn: sfn.describe_execution(executionArn=a),
                      lambda d: d["status"] != "RUNNING", "a terminal execution", budget)
        if final["status"] == "SUCCEEDED":
            break
        time.sleep(2)
    assert final["status"] == "SUCCEEDED", (
        f"no execution succeeded; the last ended {final['status']!r}: {final.get('error')!r}"
    )
    assert len(listed) == 1 and listed[0]["executionArn"] == exec_arn, (
        f"the first listing should hold this execution's one Map Run; got {len(listed)} entr(ies)"
    )
    run_arn = listed[0]["mapRunArn"]

    entry = _poll(lambda: sfn.list_map_runs(executionArn=exec_arn)["mapRuns"],
                  lambda rs: len(rs) == 1 and "stopDate" in rs[0],
                  "a listed Map Run with a stopDate", 60.0)[0]
    described = sfn.describe_map_run(mapRunArn=run_arn)
    assert described["status"] == "SUCCEEDED", f"DescribeMapRun status {described['status']!r}"
    assert entry["mapRunArn"] == run_arn == described["mapRunArn"], (
        "the listed Map Run ARN changed between the first listing, the last and DescribeMapRun"
    )
    assert entry["executionArn"] == exec_arn == described["executionArn"], (
        "the listed and described Map Run name different executions"
    )
    assert entry["startDate"] == described["startDate"], (
        f"listed startDate {entry['startDate']!r} != described {described['startDate']!r}"
    )
    assert entry["stopDate"] == described["stopDate"] and entry["stopDate"] >= entry["startDate"], (
        f"listed stopDate {entry['stopDate']!r}, described {described['stopDate']!r}, "
        f"start {entry['startDate']!r}"
    )
    assert entry["stateMachineArn"].endswith(f":stateMachine:{name}/{_STAGES[0]}"), (
        f"the listed stateMachineArn should name this machine and its Map label; "
        f"it ends {entry['stateMachineArn'].rsplit(':', 1)[-1]!r}"
    )
    assert described["itemCounts"]["succeeded"] == 2 and described["itemCounts"]["total"] == 2, (
        f"DescribeMapRun item counts {described['itemCounts']!r}, expected 2 of 2 succeeded"
    )

    started = [e["mapRunStartedEventDetails"]["mapRunArn"] for e in _history(sfn, exec_arn)
               if e["type"] == "MapRunStarted"]
    assert started == [run_arn], (
        f"history should hold one MapRunStarted naming the listed run; held {len(started)}, "
        f"matching: {started == [run_arn]}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
