"""express-start-execution-same-name-and-input-runs-twice."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "express-start-execution-same-name-and-input-runs-twice"
GROUP = "idempotency"
SERVICES = ["stepfunctions"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await_gone(sfn, arns: list[str], budget_s: float = 300.0) -> None:
    """Poll each deleted machine until it no longer describes, so the role outlives them all."""
    deadline = time.monotonic() + budget_s
    for arn in arns:
        while True:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                    break
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"a deleted state machine still describes after {budget_s:.0f} s")
            time.sleep(2)


def _machine(ctx, sfn, role_arn: str, definition: dict, kind: str, made: list[str],
             name: str | None = None) -> str:
    """Create a machine of ``kind``; retried while the fresh role is not yet assumable."""
    name = name or ctx.unique_name("sim2real-sfn-xreuse-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type=kind,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # IAM exposes no condition that reports when Step Functions may assume a new role
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        made.append(arn)
        ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                                 "StateMachineDoesNotExist"))
        expected = rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:stateMachine:{re.escape(name)}"
        assert re.fullmatch(expected, arn), (
            f"CreateStateMachine should answer the machine's own ARN, got {arn!r}"
        )
        return arn
    raise AssertionError("unreachable")


def _recorder_runs(sfn, recorder: str, ended: dict) -> list[dict]:
    """Every run of the recording machine with its parsed input; ``ended`` caches finished ones."""
    runs = []
    for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=recorder):
        for item in page["executions"]:
            arn = item["executionArn"]
            if arn not in ended:
                desc = sfn.describe_execution(executionArn=arn)
                seen = {"status": desc["status"], "input": json.loads(desc["input"])}
                if seen["status"] == "RUNNING":
                    runs.append(seen)
                    continue
                ended[arn] = seen
            runs.append(ended[arn])
    return runs


def _wait_for(sfn, recorder: str, done, what: str, budget_s: float) -> list[dict]:
    """Poll the recording machine's runs until ``done(runs)`` holds; raise naming ``what``."""
    deadline = time.monotonic() + budget_s
    ended: dict = {}
    while True:
        runs = _recorder_runs(sfn, recorder, ended)
        if done(runs):
            return runs
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s:.0f} s; recorded runs: {runs!r}")
        time.sleep(2)


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 600.0 if left is None else left
    return max(10.0, min(cap, left - 120.0))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartExecution is not idempotent for EXPRESS workflows: two calls with one name and one
    input each start a run, under distinct execution ARNs, and both runs do their work.
    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StartExecution.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    recorder_def = {"StartAt": "Seen", "States": {"Seen": {"Type": "Pass", "End": True}}}
    role_name = ctx.unique_name("sim2real-sfn-xreuse-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole should answer the role's own ARN, got {role_arn!r}"
    )
    recorder_name = ctx.unique_name("sim2real-sfn-xreuse-")
    partition = role_arn.split(":")[1]
    recorder_arn = f"arn:{partition}:states:{ctx.region}:{ctx.account}:stateMachine:{recorder_name}"
    iam.put_role_policy(RoleName=role_name, PolicyName="start-recorder", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "states:StartExecution",
                       "Resource": recorder_arn}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="start-recorder"),
        "NoSuchEntity"))
    # runs after every machine's delete and before the grant and role go: they outlive the machines
    machines: list[str] = []
    ctx.on_cleanup(lambda: _await_gone(sfn, machines))
    recorder = _machine(ctx, sfn, role_arn, recorder_def, "STANDARD", machines, recorder_name)
    assert recorder == recorder_arn, (
        f"the recording machine should be created at the ARN its grant names, got {recorder!r}"
    )

    # each run hands its own execution id to the recording machine, one recorded run per start
    report_def = {"StartAt": "Report", "States": {"Report": {
        "Type": "Task", "Resource": "arn:aws:states:::states:startExecution",
        "Parameters": {"StateMachineArn": recorder, "Input": {"parent.$": "$$.Execution.Id"}},
        "End": True,
    }}}
    express = _machine(ctx, sfn, role_arn, report_def, "EXPRESS", machines)
    probe = _machine(ctx, sfn, role_arn, report_def, "STANDARD", machines)

    # a Standard twin of the same task proves the inline grant reached Step Functions first
    for attempt in range(6):
        probe_run = sfn.start_execution(stateMachineArn=probe, input="{}")["executionArn"]
        probe_shape = re.escape(probe.replace(":stateMachine:", ":execution:", 1)) + ":" + _UUID
        assert re.fullmatch(probe_shape, probe_run), (
            f"an unnamed Standard run should answer <machine execution arn>:<uuid>, got {probe_run!r}"
        )
        deadline = time.monotonic() + 60
        while (status := sfn.describe_execution(executionArn=probe_run)["status"]) == "RUNNING":
            if time.monotonic() > deadline:
                raise AssertionError("the grant probe run was still RUNNING after 60 s")
            time.sleep(1)
        if status == "SUCCEEDED":
            break
        assert attempt < 5, f"the grant probe never succeeded; its last run ended {status!r}"
        time.sleep(min(2 ** attempt, 10))

    name = ctx.unique_name("same-")
    payload = json.dumps({"order": 7})
    first = sfn.start_execution(stateMachineArn=express, name=name, input=payload)["executionArn"]
    second = sfn.start_execution(stateMachineArn=express, name=name, input=payload)["executionArn"]

    shape = re.compile(
        re.escape(express.replace(":stateMachine:", ":express:", 1)) + ":" + re.escape(name)
        + ":" + _UUID
    )
    assert shape.fullmatch(first) and shape.fullmatch(second), (
        f"each EXPRESS start should answer <machine express arn>:{name}:<uuid>, got "
        f"{first!r} and {second!r}"
    )
    assert first != second, (
        f"a repeated EXPRESS start with the same name and input should mint a new run, "
        f"both calls answered {first!r}"
    )

    # express runs are at-least-once, so a parent may report more than once: compare sets
    wanted = {first, second}

    def express_parents(runs):
        return {r["input"].get("parent") for r in runs if ":express:" in r["input"].get("parent", "")}

    runs = _wait_for(
        sfn, recorder,
        lambda rs: express_parents(rs) >= wanted and all(r["status"] != "RUNNING" for r in rs),
        "both EXPRESS runs did not reach the recording machine", _budget(ctx, 240.0),
    )
    parents = express_parents(runs)
    assert parents == wanted, (
        f"the recorded EXPRESS parents should be exactly the two runs started, got "
        f"{len(parents)} distinct parent(s), {len(parents & wanted)} of them started here"
    )
    statuses = {r["status"] for r in runs}
    assert statuses == {"SUCCEEDED"}, f"every recorded run should succeed, got {sorted(statuses)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
