"""start-execution-sync-task-non-arn-state-machine-fails-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-sync-task-non-arn-state-machine-fails-rejected"
GROUP = "nested-execution"
SERVICES = ["stepfunctions"]

_SYNC = "arn:aws:states:::states:startExecution.sync"
_NOT_AN_ARN = "not-really-an-arn"


def _gone(fn, *codes):
    """A cleanup running ``fn`` that returns only on the resource's own not-found codes."""
    def run() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise
    return run


def _budget(ctx, floor_s: float = 30.0, reserve_s: float = 20.0) -> float:
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 240.0) - reserve_s)


def _role(ctx, iam, name, service, policy):
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _await_deleted(ctx, sfn, arns):
    """Poll every machine in ``arns`` until it reads absent, so its role outlives it."""
    deadline = time.monotonic() + _budget(ctx, floor_s=20.0, reserve_s=10.0)
    pending = list(arns)
    while pending:
        still = []
        for arn in pending:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
                still.append(arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
        pending = still
        if pending:
            if time.monotonic() > deadline:
                raise AssertionError(f"{len(pending)} state machine(s) still present after delete")
            time.sleep(1)


def _machine(ctx, sfn, arns, scope, definition, role_arn, kind="STANDARD"):
    """CreateStateMachine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type=kind,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDeniedException" and attempt < 9:
                time.sleep(min(2 ** attempt, 8))
                continue
            raise
        ctx.on_cleanup(_gone(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
        arns.append(arn)
        assert arn == f"{scope}:stateMachine:{name}", f"CreateStateMachine returned ARN {arn!r}"
        return arn
    raise AssertionError("unreachable")


def _terminal(ctx, sfn, execution_arn):
    deadline = time.monotonic() + _budget(ctx)
    while True:
        d = sfn.describe_execution(executionArn=execution_arn)
        if d["status"] != "RUNNING":
            return d
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at the deadline: {d['status']!r}")
        time.sleep(2)


def _history(sfn, execution_arn):
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [e for p in pages for e in p["events"]]


def _run_settled(ctx, sfn, machine_arn, payload):
    """Start an execution; restart while the brand-new role cannot yet be assumed by the service."""
    for attempt in range(10):
        start = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))
        d = _terminal(ctx, sfn, start["executionArn"])
        if "not authorized to assume the provided role" in (d.get("cause") or "") and attempt < 9:
            time.sleep(min(2 ** attempt, 8))
            continue
        return start["executionArn"], d
    raise AssertionError("unreachable")


def _retire(ctx, sfn, arns):
    """Delete every machine and wait until each reads StateMachineDoesNotExist."""
    for arn in arns:
        sfn.delete_state_machine(stateMachineArn=arn)
    _await_deleted(ctx, sfn, arns)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A startExecution.sync Task naming a StateMachineArn that is not an ARN fails the execution with
    StepFunctions.InvalidArnException in one TaskFailed event, with no TaskSubmitted event in its history.
    """
    iam, sfn = ctx.client("iam"), ctx.client("stepfunctions")
    account = ctx.client("sts").get_caller_identity()["Account"]
    scope = f"arn:aws:states:{ctx.region}:{account}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:StartExecution",
         "Resource": f"{scope}:stateMachine:sim2real-sm-*"},
        {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
         "Resource": f"{scope}:execution:sim2real-sm-*:*"},
        # .sync tasks learn of child completion through the service-managed EventBridge rule.
        {"Effect": "Allow", "Action": ["events:PutTargets", "events:PutRule", "events:DescribeRule"],
         "Resource": f"arn:aws:events:{ctx.region}:{account}:rule/StepFunctionsGetEventsForStepFunctionsExecutionRule"}]}
    role_arn = _role(ctx, iam, ctx.unique_name("sim2real-nsa-"), "states.amazonaws.com", policy)
    arns: list = []
    ctx.on_cleanup(lambda: _await_deleted(ctx, sfn, arns))

    child = _machine(ctx, sfn, arns, scope, {"StartAt": "Done", "States": {
        "Done": {"Type": "Pass", "Result": {"child": "ok"}, "End": True}}}, role_arn)

    def parent(target):
        return {"StartAt": "Nest", "States": {"Nest": {
            "Type": "Task", "Resource": _SYNC,
            "Parameters": {"StateMachineArn": target, "Input": {"from": "parent"}}, "End": True}}}

    good = _machine(ctx, sfn, arns, scope, parent(child), role_arn)
    bad = _machine(ctx, sfn, arns, scope, parent(_NOT_AN_ARN), role_arn)

    # The legal neighbour: the same Task naming the check's own child is submitted and succeeds.
    good_arn, ok = _run_settled(ctx, sfn, good, {})
    assert ok["status"] == "SUCCEEDED", (
        f"control parent naming a real child ended {ok['status']!r}: {ok.get('error')!r}")
    report = json.loads(ok["output"])
    assert json.loads(report["Output"]) == {"child": "ok"}, f"control child output was {report['Output']!r}"
    good_types = [e["type"] for e in _history(sfn, good_arn)]
    assert "TaskSubmitted" in good_types and "TaskSucceeded" in good_types, (
        f"control parent events were {good_types!r}")

    execution_arn, d = _run_settled(ctx, sfn, bad, {})
    assert d["status"] == "FAILED", f"parent naming a non-ARN ended {d['status']!r}, expected FAILED"
    assert d.get("error") == "StepFunctions.InvalidArnException", (
        f"execution error was {d.get('error')!r}, expected StepFunctions.InvalidArnException")
    cause = re.compile(
        r"Invalid Arn: 'Invalid ARN prefix: " + re.escape(_NOT_AN_ARN) + r"' \(Service: AWSStepFunctions; "
        r"Status Code: 400; Error Code: InvalidArn; Request ID: [0-9a-f-]{36}; Proxy: null\)")
    assert cause.fullmatch(d.get("cause") or ""), f"execution cause was {d.get('cause')!r}"

    events = _history(sfn, execution_arn)
    types = [e["type"] for e in events]
    absent = {"TaskSubmitted", "TaskSubmitFailed", "TaskStartFailed"} & set(types)
    assert not absent, f"refused task recorded {sorted(absent)!r}; event types were {types!r}"
    assert types == ["ExecutionStarted", "TaskStateEntered", "TaskScheduled", "TaskStarted",
                     "TaskFailed", "ExecutionFailed"], f"event types were {types!r}"
    failed = [e["taskFailedEventDetails"] for e in events if e["type"] == "TaskFailed"]
    assert len(failed) == 1, f"expected exactly one TaskFailed event, got {len(failed)}"
    details = dict(failed[0])
    assert cause.fullmatch(details.pop("cause", "")), f"TaskFailed cause was {failed[0].get('cause')!r}"
    assert details == {"resourceType": "states", "resource": "startExecution.sync",
                       "error": "StepFunctions.InvalidArnException"}, f"TaskFailed details were {details!r}"
    scheduled = [e["taskScheduledEventDetails"] for e in events if e["type"] == "TaskScheduled"]
    assert json.loads(scheduled[0]["parameters"])["StateMachineArn"] == _NOT_AN_ARN, (
        f"TaskScheduled parameters were {scheduled[0]['parameters']!r}")

    _retire(ctx, sfn, arns)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
