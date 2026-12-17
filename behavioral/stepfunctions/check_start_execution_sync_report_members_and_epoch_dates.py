"""start-execution-sync-report-members-and-epoch-dates."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-sync-report-members-and-epoch-dates"
GROUP = "nested-execution"
SERVICES = ["stepfunctions"]

_START = "arn:aws:states:::states:startExecution"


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

_REPORT_STANDARD = {"ExecutionArn", "Input", "InputDetails", "Name", "Output", "OutputDetails",
                    "RedriveCount", "RedriveStatus", "RedriveStatusReason", "StartDate",
                    "StateMachineArn", "Status", "StopDate"}
_REPORT_EXPRESS = {"ExecutionArn", "Input", "InputDetails", "Name", "Output", "OutputDetails",
                   "StartDate", "StateMachineArn", "Status", "StopDate"}
_REPORT_FAILED = {"Cause", "Error", "ExecutionArn", "Input", "InputDetails", "Name", "RedriveCount",
                  "RedriveStatus", "StartDate", "StateMachineArn", "Status", "StopDate"}
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _epoch_ms(report, label, parent):
    """Integer dates in epoch ms, ordered, and inside the parent execution's own run."""
    lo, hi = _ms(parent["startDate"]) - 5000, _ms(parent["stopDate"]) + 5000
    for key in ("StartDate", "StopDate"):
        v = report[key]
        assert type(v) is int, f"{label} {key} is {type(v).__name__} {v!r}, expected integer epoch ms"
        assert lo <= v <= hi, f"{label} {key} {v} lies outside the parent's run [{lo}, {hi}] in epoch ms"
    assert report["StartDate"] <= report["StopDate"], (
        f"{label} StartDate {report['StartDate']} is after StopDate {report['StopDate']}")


def _ms(when):
    return round(when.timestamp() * 1000)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """startExecution.sync and .sync:2 report the child with a fixed member set, epoch-ms dates and
    Redrive members for Standard children only; a failed child's report becomes the TaskFailed cause.
    """
    iam, sfn = ctx.client("iam"), ctx.client("stepfunctions")
    account = ctx.client("sts").get_caller_identity()["Account"]
    scope = f"arn:aws:states:{ctx.region}:{account}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:StartExecution",
         "Resource": f"{scope}:stateMachine:sim2real-sm-*"},
        {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
         "Resource": [f"{scope}:execution:sim2real-sm-*:*", f"{scope}:express:sim2real-sm-*:*:*"]},
        # .sync tasks learn of child completion through the service-managed EventBridge rule.
        {"Effect": "Allow", "Action": ["events:PutTargets", "events:PutRule", "events:DescribeRule"],
         "Resource": f"arn:aws:events:{ctx.region}:{account}:rule/StepFunctionsGetEventsForStepFunctionsExecutionRule"}]}
    role_arn = _role(ctx, iam, ctx.unique_name("sim2real-srm-"), "states.amazonaws.com", policy)
    arns: list = []
    ctx.on_cleanup(lambda: _await_deleted(ctx, sfn, arns))

    leaf = {"StartAt": "Leaf", "States": {"Leaf": {"Type": "Pass", "Result": {"leaf": 7}, "End": True}}}
    std = _machine(ctx, sfn, arns, scope, leaf, role_arn)
    exp = _machine(ctx, sfn, arns, scope, leaf, role_arn, kind="EXPRESS")
    failing = _machine(ctx, sfn, arns, scope, {"StartAt": "Stop", "States": {
        "Stop": {"Type": "Fail", "Error": "ChildErr", "Cause": "child cause"}}}, role_arn)

    def task(pattern, target, nxt=None):
        t = {"Type": "Task", "Resource": f"{_START}.{pattern}", "ResultPath": None,
             "Parameters": {"StateMachineArn": target, "Input": {"from": "parent"}}}
        t.update({"Next": nxt} if nxt else {"End": True})
        return t

    parent = _machine(ctx, sfn, arns, scope, {"StartAt": "A", "States": {
        "A": task("sync", std, "B"), "B": task("sync", exp, "C"), "C": task("sync:2", std)}}, role_arn)
    fparent = _machine(ctx, sfn, arns, scope, {"StartAt": "F", "States": {"F": task("sync", failing)}},
                       role_arn)

    ex, d = _run_settled(ctx, sfn, parent, {})
    assert d["status"] == "SUCCEEDED", f"parent ended {d['status']!r}: {d.get('error')!r} {d.get('cause')!r}"
    done = [e["taskSucceededEventDetails"] for e in _history(sfn, ex) if e["type"] == "TaskSucceeded"]
    assert [(x["resource"], x["resourceType"]) for x in done] == [
        ("startExecution.sync", "states"), ("startExecution.sync", "states"),
        ("startExecution.sync:2", "states")], f"TaskSucceeded resources were {done!r}"
    std1, exp1, std2 = (json.loads(x["output"]) for x in done)

    assert set(std1) == _REPORT_STANDARD, f"Standard .sync report keys were {sorted(std1)!r}"
    assert set(exp1) == _REPORT_EXPRESS, f"Express .sync report keys were {sorted(exp1)!r}"
    assert set(std2) == _REPORT_STANDARD, f"Standard .sync:2 report keys were {sorted(std2)!r}"
    for label, r in (("Standard .sync", std1), ("Express .sync", exp1), ("Standard .sync:2", std2)):
        assert r["InputDetails"] == {"Included": True}, f"{label} InputDetails {r['InputDetails']!r}"
        assert r["OutputDetails"] == {"Included": True}, f"{label} OutputDetails {r['OutputDetails']!r}"
        assert r["Status"] == "SUCCEEDED", f"{label} Status {r['Status']!r}"
        assert re.fullmatch(_UUID, r["Name"]), f"{label} Name has an unexpected shape: {r['Name']!r}"
        _epoch_ms(r, label, d)

    # .sync carries the child's input and output as JSON text, .sync:2 as JSON values.
    assert std1["Input"] == '{"from":"parent"}' and std1["Output"] == '{"leaf":7}', (
        f".sync Input/Output were {std1['Input']!r} / {std1['Output']!r}")
    assert exp1["Input"] == '{"from":"parent"}' and exp1["Output"] == '{"leaf":7}', (
        f"Express .sync Input/Output were {exp1['Input']!r} / {exp1['Output']!r}")
    assert std2["Input"] == {"from": "parent"} and std2["Output"] == {"leaf": 7}, (
        f".sync:2 Input/Output were {std2['Input']!r} / {std2['Output']!r}")

    for r in (std1, std2):
        assert r["StateMachineArn"] == std, "Standard report names another state machine"
        assert r["ExecutionArn"] == f"{scope}:execution:{std.rsplit(':', 1)[1]}:{r['Name']}", (
            "Standard report ExecutionArn is not the child's execution ARN")
        assert (r["RedriveCount"], r["RedriveStatus"], r["RedriveStatusReason"]) == (
            0, "NOT_REDRIVABLE", "Execution is SUCCEEDED and cannot be redriven"), (
            f"Redrive members were {r['RedriveCount']!r} {r['RedriveStatus']!r} {r['RedriveStatusReason']!r}")
        # The report's dates are the child's own, as DescribeExecution reads them.
        child = sfn.describe_execution(executionArn=r["ExecutionArn"])
        assert abs(r["StartDate"] - _ms(child["startDate"])) <= 5000, (
            f"report StartDate {r['StartDate']} vs child startDate {_ms(child['startDate'])}")
        assert abs(r["StopDate"] - _ms(child["stopDate"])) <= 5000, (
            f"report StopDate {r['StopDate']} vs child stopDate {_ms(child['stopDate'])}")
    assert exp1["StateMachineArn"] == exp, "Express report names another state machine"
    assert re.fullmatch(rf"{re.escape(scope)}:express:{re.escape(exp.rsplit(':', 1)[1])}:"
                        rf"{re.escape(exp1['Name'])}:{_UUID}", exp1["ExecutionArn"]), (
        "Express report ExecutionArn has an unexpected shape")
    assert std1["ExecutionArn"] != std2["ExecutionArn"], "both Standard tasks report one execution"

    ex2, d2 = _run_settled(ctx, sfn, fparent, {})
    assert (d2["status"], d2.get("error")) == ("FAILED", "States.TaskFailed"), (
        f"parent of a failing child ended {d2['status']!r} with error {d2.get('error')!r}")
    events = _history(sfn, ex2)
    failed = [e["taskFailedEventDetails"] for e in events if e["type"] == "TaskFailed"]
    assert len(failed) == 1, f"expected one TaskFailed event, got {len(failed)}"
    assert (failed[0]["resourceType"], failed[0]["resource"], failed[0]["error"]) == (
        "states", "startExecution.sync", "States.TaskFailed"), f"TaskFailed details were {failed[0]!r}"
    report = json.loads(failed[0]["cause"])
    assert set(report) == _REPORT_FAILED, f"failed child report keys were {sorted(report)!r}"
    assert (report["Status"], report["Error"], report["Cause"]) == ("FAILED", "ChildErr", "child cause"), (
        f"failed child report carried {report['Status']!r} {report['Error']!r} {report['Cause']!r}")
    assert report["InputDetails"] == {"Included": True}, f"InputDetails {report['InputDetails']!r}"
    assert (report["RedriveCount"], report["RedriveStatus"]) == (0, "REDRIVABLE"), (
        f"failed child Redrive members were {report['RedriveCount']!r} {report['RedriveStatus']!r}")
    _epoch_ms(report, "failed child", d2)
    assert json.loads(d2["cause"]) == report, "ExecutionFailed cause differs from the TaskFailed cause"
    child = sfn.describe_execution(executionArn=report["ExecutionArn"])
    assert (child["status"], child.get("error"), child.get("cause")) == ("FAILED", "ChildErr", "child cause"), (
        f"failed child reads {child['status']!r} {child.get('error')!r} {child.get('cause')!r}")
    assert abs(report["StartDate"] - _ms(child["startDate"])) <= 5000, (
        f"failed child report StartDate {report['StartDate']} vs startDate {_ms(child['startDate'])}")
    assert abs(report["StopDate"] - _ms(child["stopDate"])) <= 5000, (
        f"failed child report StopDate {report['StopDate']} vs stopDate {_ms(child['stopDate'])}")

    _retire(ctx, sfn, arns)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
