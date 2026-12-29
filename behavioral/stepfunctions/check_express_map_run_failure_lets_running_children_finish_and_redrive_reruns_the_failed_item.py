"""express-map-run-failure-lets-running-children-finish-and-redrive-reruns-the-failed-item."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "express-map-run-failure-lets-running-children-finish-and-redrive-reruns-the-failed-item"
GROUP = "map-runs"
SERVICES = ["stepfunctions"]

_LABEL = "Fanout"
_SFN_TAGS = [{"key": "sim2real", "value": CHECK}]
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_HOLD_S = 30


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _machine(ctx, sfn, name: str, definition: dict, role_arn: str, made: list) -> str:
    """CreateStateMachine retried while the new role is not yet assumable; deletion registered."""
    arn = None
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(name=name, definition=json.dumps(definition),
                                           roleArn=role_arn, type="STANDARD",
                                           tags=_SFN_TAGS)["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    made.append(arn)
    return arn


def _all_gone(sfn, arns: list, budget_s: float) -> None:
    """Wait until every deleted machine no longer describes, so the role outlives them all."""
    deadline = time.monotonic() + budget_s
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
        if pending and time.monotonic() > deadline:
            raise AssertionError(f"{len(pending)} state machine(s) still present {budget_s}s "
                                 "after their delete")
        if pending:
            time.sleep(2)


def _stop_if_running(sfn, execution_arn: str) -> None:
    """Stop the execution unless it has already ended."""
    if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution_arn, cause="check teardown")


def _settled(read, done, budget_s: float, what: str):
    """``read()`` polled until ``done(result)``; raises past ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {result!r}")
        time.sleep(2)


def _resolved(desc: dict) -> int:
    """Items of a Map Run description that have reached an outcome."""
    c = desc["itemCounts"]
    return c["succeeded"] + c["failed"] + c["timedOut"] + c["aborted"]


def _only_map_run(sfn, execution_arn: str, prefix: str) -> str:
    runs = sfn.list_map_runs(executionArn=execution_arn)["mapRuns"]
    assert len(runs) == 1, f"expected one Map Run for the execution, got {len(runs)}"
    arn = runs[0]["mapRunArn"]
    assert arn.startswith(prefix), f"the Map Run ARN {arn!r} does not start with {prefix!r}"
    return arn


def _shaped(arn: str, prefix: str) -> str:
    """``arn`` after asserting it starts with ``prefix``."""
    assert arn.startswith(prefix), f"the ARN {arn!r} does not start with {prefix!r}"
    return arn


def _children(sfn, map_run: str) -> dict:
    """Every child execution the Map Run lists, by ARN: (status, startDate)."""
    found, token = {}, None
    while True:
        kwargs = {"mapRunArn": map_run, "maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = sfn.list_executions(**kwargs)
        for e in page["executions"]:
            found[e["executionArn"]] = (e["status"], e["startDate"])
        token = page.get("nextToken")
        if not token:
            return found


def _statuses(children: dict) -> list:
    return sorted(status for status, _ in children.values())


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Map Run of EXPRESS children that fails lets its running children finish (none aborted);
    redriving the parent reruns the failed item's child alone (it lists again with a later start),
    leaves the succeeded children as they ran, and the Map Run ends with all succeeded.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/redrive-map-run.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    left = ctx.time_left()
    left = 600.0 if left is None else left

    role_name = ctx.unique_name("sim2real-sfnrdmr-role-")
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    partition = role_arn.split(":")[1]
    base = f"arn:{partition}:states:{ctx.region}:{ctx.account}"
    gate_name = ctx.unique_name("sim2real-sfnrdmr-gate-")
    parent_name = ctx.unique_name("sim2real-sfnrdmr-sm-")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["states:StartExecution"],
             "Resource": [f"{base}:stateMachine:{parent_name}"]},
            {"Effect": "Allow",
             "Action": ["states:DescribeExecution", "states:StopExecution",
                        "states:RedriveExecution"],
             "Resource": [f"{base}:execution:{parent_name}/{_LABEL}:*",
                          f"{base}:execution:{gate_name}:*"]},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="map-run", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="map-run"), "NoSuchEntity"))

    gate_def = {"StartAt": "Hold",
                "States": {"Hold": {"Type": "Wait", "Seconds": 600, "End": True}}}
    item_states = {
        "Route": {
            "Type": "Choice",
            "Choices": [{"Variable": "$.item.kind", "StringEquals": "gated", "Next": "ReadGate"}],
            "Default": "Linger",
        },
        "ReadGate": {
            "Type": "Task",
            "Resource": f"arn:{partition}:states:::aws-sdk:sfn:describeExecution",
            "Parameters": {"ExecutionArn.$": "$.gateArn"},
            "ResultSelector": {"status.$": "$.Status"},
            "ResultPath": "$.gate",
            "Retry": [{"ErrorEquals": ["States.ALL"], "IntervalSeconds": 2, "MaxAttempts": 5,
                       "BackoffRate": 1.5}],
            "Next": "GateOpen",
        },
        "GateOpen": {
            "Type": "Choice",
            "Choices": [{"Variable": "$.gate.status", "StringEquals": "RUNNING",
                         "Next": "Refuse"}],
            "Default": "Done",
        },
        "Refuse": {"Type": "Fail", "Error": "GateClosed", "Cause": "the gate execution runs"},
        "Linger": {"Type": "Wait", "SecondsPath": "$.item.s", "Next": "Done"},
        "Done": {"Type": "Succeed"},
    }
    parent_def = {
        "StartAt": _LABEL,
        "States": {
            _LABEL: {
                "Type": "Map",
                "Label": _LABEL,
                "ItemsPath": "$.items",
                "MaxConcurrency": 3,
                "ToleratedFailureCount": 0,
                "ItemSelector": {"item.$": "$$.Map.Item.Value", "gateArn.$": "$.gateArn"},
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "EXPRESS"},
                    "StartAt": "Route",
                    "States": item_states,
                },
                "ResultPath": None,
                "End": True,
            }
        },
    }
    machines: list = []
    # Registered before the machines, so it runs after every one of their deletes was sent.
    ctx.on_cleanup(lambda: _all_gone(sfn, machines, 240.0))
    gate_arn = _machine(ctx, sfn, gate_name, gate_def, role_arn, machines)
    parent_arn = _machine(ctx, sfn, parent_name, parent_def, role_arn, machines)

    def finished(execution_arn: str) -> dict:
        return _settled(lambda: sfn.describe_execution(executionArn=execution_arn),
                        lambda d: d["status"] != "RUNNING", min(300.0, left / 3),
                        "a terminal parent execution")

    # A new role can be refused for a while after the machine accepts it: a run whose gate is
    # already open is retried until the wiring works.
    warm = None
    for attempt in range(6):
        open_gate = sfn.start_execution(stateMachineArn=gate_arn)["executionArn"]
        sfn.stop_execution(executionArn=open_gate, cause="pre-opened gate")
        warm_run = sfn.start_execution(
            stateMachineArn=parent_arn,
            input=json.dumps({"gateArn": open_gate,
                              "items": [{"kind": "gated", "s": 0}, {"kind": "wait", "s": 1}]}),
        )["executionArn"]
        warm = finished(warm_run)
        if warm["status"] == "SUCCEEDED":
            break
        time.sleep(min(2 ** attempt, 15))  # poll-interval: waits out role policy propagation
    assert warm["status"] == "SUCCEEDED", (
        f"a Map Run whose gate was already open ended {warm['status']!r}: {warm.get('error')!r}"
    )

    items = [{"kind": "gated", "s": 0}, {"kind": "wait", "s": _HOLD_S},
             {"kind": "wait", "s": _HOLD_S}]
    # A run whose children could not start yet (the role still propagating) fails with another
    # error and no item started; only that case is run again, with a fresh gate.
    seen = []
    for attempt in range(3):
        gate_run = sfn.start_execution(stateMachineArn=gate_arn)["executionArn"]
        ctx.on_cleanup(lambda g=gate_run: _stop_if_running(sfn, g))
        _shaped(gate_run, f"{base}:execution:{gate_name}:")
        parent_run = sfn.start_execution(
            stateMachineArn=parent_arn, input=json.dumps({"gateArn": gate_run, "items": items}),
        )["executionArn"]
        _shaped(parent_run, f"{base}:execution:{parent_name}:")
        ctx.on_cleanup(lambda p=parent_run: _stop_if_running(sfn, p))
        first = finished(parent_run)
        seen.append((first["status"], first.get("error"), (first.get("cause") or "")[:300]))
        if first.get("error") == "States.ExceedToleratedFailureThreshold":
            break
        sfn.stop_execution(executionArn=gate_run, cause="unused gate")
        time.sleep(5 * (attempt + 1))  # poll-interval: waits out role policy propagation
    assert first["status"] == "FAILED", f"with the gate closed the parent ended {seen!r}"
    map_run_prefix = f"{base}:mapRun:{parent_name}/{_LABEL}:"
    map_run = _only_map_run(sfn, parent_run, map_run_prefix)
    # Item counts can trail the Map Run's status: wait until every item has an outcome.
    failed_run = _settled(lambda: sfn.describe_map_run(mapRunArn=map_run),
                          lambda d: d["status"] != "RUNNING" and _resolved(d) == 3,
                          min(300.0, left / 3), "a terminal Map Run with every item counted")
    keys = ("total", "pending", "running", "succeeded", "failed", "timedOut", "aborted")
    counts = {k: failed_run["itemCounts"][k] for k in keys}
    assert counts == {"total": 3, "pending": 0, "running": 0, "succeeded": 2, "failed": 1,
                      "timedOut": 0, "aborted": 0}, (
        f"the failed Map Run counted items {counts!r}"
    )
    assert (failed_run["status"], first.get("error")) == (
        "FAILED", "States.ExceedToleratedFailureThreshold"), (
        f"the Map Run ended {failed_run['status']!r}; the parent runs ended {seen!r}"
    )
    assert first.get("redriveStatus") == "REDRIVABLE", (
        f"the failed parent reported redriveStatus {first.get('redriveStatus')!r}"
    )

    # The child listing is eventually consistent: wait until it shows all three outcomes.
    before = _settled(lambda: _children(sfn, map_run),
                      lambda c: _statuses(c) == ["FAILED", "SUCCEEDED", "SUCCEEDED"],
                      min(120.0, left / 6), "the failed Map Run's three children listed")
    kept = {a: v for a, v in before.items() if v[0] == "SUCCEEDED"}

    sfn.stop_execution(executionArn=gate_run, cause="open the gate")
    _settled(lambda: sfn.describe_execution(executionArn=gate_run)["status"],
             lambda s: s != "RUNNING", 60.0, "a stopped gate execution")
    sfn.redrive_execution(executionArn=parent_run)

    second = finished(parent_run)
    assert (second["status"], second.get("redriveCount")) == ("SUCCEEDED", 1), (
        f"the redriven parent ended {second['status']!r} with redriveCount "
        f"{second.get('redriveCount')!r}"
    )
    assert _only_map_run(sfn, parent_run, map_run_prefix) == map_run, (
        "the redrive started a new Map Run"
    )
    redriven = _settled(lambda: sfn.describe_map_run(mapRunArn=map_run),
                        lambda d: d["status"] == "SUCCEEDED" and d["itemCounts"]["succeeded"] == 3,
                        min(300.0, left / 3), "a SUCCEEDED Map Run counting 3 succeeded items")
    counts = {k: redriven["itemCounts"][k] for k in keys}
    assert (redriven["status"], redriven.get("redriveCount")) == ("SUCCEEDED", 1), (
        f"the redriven Map Run ended {redriven['status']!r} with redriveCount "
        f"{redriven.get('redriveCount')!r}"
    )
    assert counts == {"total": 3, "pending": 0, "running": 0, "succeeded": 3, "failed": 0,
                      "timedOut": 0, "aborted": 0}, (
        f"the redriven Map Run counted items {counts!r}"
    )
    failed_child = next(a for a, v in before.items() if v[0] == "FAILED")
    failed_start = before[failed_child][1]
    # The rerun replaces the failed child's listed run; wait until the listing shows it.
    after = _settled(lambda: _children(sfn, map_run),
                     lambda c: c.get(failed_child, ("",))[0] == "SUCCEEDED",
                     min(120.0, left / 6), "the failed child listed as succeeded")
    assert set(after) == set(before), (
        f"the redrive changed the listed children: before {before!r}, after {after!r}"
    )
    assert {a: after[a] for a in kept} == kept, (
        f"the succeeded children changed across the redrive: before {kept!r}, after {after!r}"
    )
    assert after[failed_child][1] > failed_start, (
        f"the failed child's run started {after[failed_child][1]!r}, not after its first run "
        f"{failed_start!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
