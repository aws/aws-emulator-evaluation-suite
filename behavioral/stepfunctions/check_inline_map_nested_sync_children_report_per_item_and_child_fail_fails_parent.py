"""inline-map-nested-sync-children-report-per-item-and-child-fail-fails-parent."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inline-map-nested-sync-children-report-per-item-and-child-fail-fails-parent"
GROUP = "service-integrations"
SERVICES = ["stepfunctions"]

_EXEC_ARN = re.compile(
    r"^arn:aws[a-z-]*:states:([a-z0-9-]+):(\d{12}):execution:([A-Za-z0-9_-]+):([A-Za-z0-9_-]+)$"
)
_SM_ARN = re.compile(r"^arn:aws[a-z-]*:states:([a-z0-9-]+):(\d{12}):stateMachine:([A-Za-z0-9_-]+)$")
_ITEMS = [{"n": 1}, {"n": 2}, {"n": 3}]
_REPORT_MEMBERS = {
    "ExecutionArn", "Input", "InputDetails", "Name", "Output", "OutputDetails", "RedriveCount",
    "RedriveStatus", "RedriveStatusReason", "StartDate", "StateMachineArn", "Status", "StopDate",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx, statements: list) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfnmapsync-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="run-children",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="run-children"),
        "NoSuchEntity",
    ))
    return arn


def _delete_machine(ctx, sfn, arn: str) -> None:
    """Delete the idle machine and poll until it reads DELETING or absent."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    deadline = time.monotonic() + max(20.0, (ctx.time_left() or 60.0) - 5.0)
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
            raise AssertionError(f"state machine still {status!r} after DeleteStateMachine")
        time.sleep(2.0)


def _create_machine(ctx, sfn, name: str, definition: dict, role_arn: str) -> str:
    """CreateStateMachine, retried while the new role is not yet assumable; registers its delete."""
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    ctx.on_cleanup(lambda a=arn: _delete_machine(ctx, sfn, a))
    m = _SM_ARN.match(arn)
    assert m and m.group(1) == ctx.region and m.group(3) == name, (
        f"stateMachineArn has an unexpected shape: {arn!r}"
    )
    return arn


def _stop_if_running(ctx, sfn, arn: str) -> None:
    """Stop a still-running parent (which stops its .sync children) and wait until it is terminal."""
    if sfn.describe_execution(executionArn=arn)["status"] != "RUNNING":
        return
    sfn.stop_execution(executionArn=arn)
    _wait_execution(ctx, sfn, arn)


def _wait_execution(ctx, sfn, arn: str) -> dict:
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 120.0) - 60.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at the deadline: {desc['status']!r}")
        time.sleep(1.0)


def _run_parent(
    ctx, sfn, parent_arn: str, parent_name: str, payload: dict
) -> tuple[str, dict, set]:
    """Start the parent and wait; a run refused only because the new role is not yet assumable
    is started again, at most 6 times. Also returns the children such refused runs started."""
    strays: set = set()
    for attempt in range(6):
        exec_arn = sfn.start_execution(
            stateMachineArn=parent_arn, input=json.dumps(payload)
        )["executionArn"]
        ctx.on_cleanup(lambda a=exec_arn: _stop_if_running(ctx, sfn, a))
        em = _EXEC_ARN.match(exec_arn)
        assert em and em.group(1) == ctx.region and em.group(3) == parent_name, (
            f"executionArn has an unexpected shape: {exec_arn!r}"
        )
        done = _wait_execution(ctx, sfn, exec_arn)
        cause = done.get("cause") or ""
        propagating = done["status"] == "FAILED" and "not authorized to assume" in cause
        if not propagating or attempt == 5:
            return exec_arn, done, strays
        for e in _history(sfn, exec_arn):
            d = e.get("taskSubmittedEventDetails") or {}
            if d.get("output"):
                strays.add(json.loads(d["output"])["ExecutionArn"])
        time.sleep(min(3.0 * (attempt + 1), 10.0))
    raise AssertionError("unreachable")


def _history(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [e for page in pages for e in page["events"]]


def _event_counts(events: list, resource: str) -> dict:
    """How many Map-iteration and task events of each kind name ``resource``."""
    counts: dict = {}
    for e in events:
        kind = e["type"]
        if kind.startswith("MapIteration"):
            counts[kind] = counts.get(kind, 0) + 1
        elif kind in ("TaskScheduled", "TaskSubmitted", "TaskSucceeded", "TaskFailed"):
            key = kind[0].lower() + kind[1:] + "EventDetails"
            d = e[key]
            assert (d["resourceType"], d["resource"]) == ("states", resource), (
                f"{kind} names {d['resourceType']!r}/{d['resource']!r}, expected states/{resource}"
            )
            counts[kind] = counts.get(kind, 0) + 1
    return counts


def _listed(ctx, sfn, child_arn: str, want: int) -> list:
    """The child's executions, polled until the list holds ``want`` of them."""
    deadline = time.monotonic() + max(20.0, (ctx.time_left() or 120.0) - 60.0)
    while True:
        pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=child_arn)
        listed = [e for page in pages for e in page["executions"]]
        if len(listed) >= want or time.monotonic() > deadline:
            return listed
        time.sleep(2.0)


def _assert_report(ctx, report: dict, child_arn: str, child_name: str, resource: str) -> None:
    """A per-item child report names the child's own SUCCEEDED execution."""
    assert set(report) == _REPORT_MEMBERS, (
        f"{resource} report members were {sorted(report)!r}, expected {sorted(_REPORT_MEMBERS)!r}"
    )
    m = _EXEC_ARN.match(report["ExecutionArn"])
    assert m and m.group(1) == ctx.region and m.group(3) == child_name, (
        f"{resource} report ExecutionArn has an unexpected shape: {report['ExecutionArn']!r}"
    )
    fixed = {k: report[k] for k in ("Status", "StateMachineArn", "Name", "RedriveStatus",
                                    "RedriveStatusReason", "InputDetails", "OutputDetails")}
    assert fixed == {
        "Status": "SUCCEEDED", "StateMachineArn": child_arn, "Name": m.group(4),
        "RedriveStatus": "NOT_REDRIVABLE",
        "RedriveStatusReason": "Execution is SUCCEEDED and cannot be redriven",
        "InputDetails": {"Included": True}, "OutputDetails": {"Included": True},
    }, f"{resource} report fixed members were {fixed!r}"
    start, stop = report["StartDate"], report["StopDate"]
    assert isinstance(start, int) and isinstance(stop, int) and stop >= start, (
        f"{resource} report dates are not epoch milliseconds in order: {start!r} {stop!r}"
    )


def _parent(processor_field: str, resource: str) -> dict:
    task = {
        "Type": "Task", "Resource": f"arn:aws:states:::states:{resource}",
        "Parameters": {"StateMachineArn.$": "$$.Execution.Input.child", "Input.$": "$"},
        "End": True,
    }
    return {
        "StartAt": "Fan",
        "States": {
            "Fan": {
                "Type": "Map", "ItemsPath": "$.items", "MaxConcurrency": 3,
                processor_field: {"StartAt": "RunChild", "States": {"RunChild": task}},
                "End": True,
            },
        },
    }


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An inline Map whose iteration runs a child through states:startExecution.sync:2 (ItemProcessor)
    or .sync (legacy Iterator) returns one child report per item, a parsed or string Output, and a
    child ending in Fail fails its iteration and the parent with States.TaskFailed.
    """
    sfn = ctx.client("stepfunctions")
    ok_name = ctx.unique_name("sim2real-sfnmapsync-ok-")
    bad_name = ctx.unique_name("sim2real-sfnmapsync-bad-")
    v2_name = ctx.unique_name("sim2real-sfnmapsync-v2-")
    v1_name = ctx.unique_name("sim2real-sfnmapsync-v1-")
    scope = f"{ctx.region}:{ctx.account}"
    role_arn = _make_role(ctx, [
        {"Effect": "Allow", "Action": "states:StartExecution",
         "Resource": [f"arn:aws:states:{scope}:stateMachine:{n}" for n in (ok_name, bad_name)]},
        {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
         "Resource": [f"arn:aws:states:{scope}:execution:{n}:*" for n in (ok_name, bad_name)]},
        {"Effect": "Allow", "Action": ["events:PutTargets", "events:PutRule", "events:DescribeRule"],
         "Resource": f"arn:aws:events:{scope}:rule/"
                     "StepFunctionsGetEventsForStepFunctionsExecutionRule"},
    ])

    ok_arn = _create_machine(ctx, sfn, ok_name, {
        "StartAt": "Echo",
        "States": {"Echo": {"Type": "Pass", "Parameters": {"item.$": "$.n", "via": "child"},
                            "End": True}},
    }, role_arn)
    bad_arn = _create_machine(ctx, sfn, bad_name, {
        "StartAt": "Refuse",
        "States": {"Refuse": {"Type": "Fail", "Error": "ItemRefused", "Cause": "child refused"}},
    }, role_arn)
    v2_arn = _create_machine(ctx, sfn, v2_name, _parent("ItemProcessor", "startExecution.sync:2"),
                             role_arn)
    v1_arn = _create_machine(ctx, sfn, v1_name, _parent("Iterator", "startExecution.sync"),
                             role_arn)

    runs = [(v2_arn, v2_name, "startExecution.sync:2"), (v1_arn, v1_name, "startExecution.sync")]
    ok_seen: set = set()
    ok_strays: set = set()
    for parent_arn, parent_name, resource in runs:
        exec_arn, done, strays = _run_parent(
            ctx, sfn, parent_arn, parent_name, {"child": ok_arn, "items": _ITEMS}
        )
        ok_strays |= strays
        assert done["status"] == "SUCCEEDED", (
            f"{resource} parent ended {done['status']!r}: {done.get('error')!r} "
            f"{done.get('cause')!r}"
        )
        reports = json.loads(done["output"])
        assert isinstance(reports, list) and len(reports) == 3, (
            f"{resource} Map output is not one report per item: {reports!r}"
        )
        decode = (lambda v: v) if resource.endswith(":2") else json.loads
        for item, report in zip(_ITEMS, reports):
            _assert_report(ctx, report, ok_arn, ok_name, resource)
            got = (decode(report["Input"]), decode(report["Output"]))
            assert got == (item, {"item": item["n"], "via": "child"}), (
                f"{resource} report for {item!r} carried Input/Output {got!r}"
            )
        arns = {r["ExecutionArn"] for r in reports}
        assert len(arns) == 3 and not arns & ok_seen, (
            f"{resource} reports do not name three new child executions: {sorted(arns)!r}"
        )
        ok_seen |= arns

        counts = _event_counts(_history(sfn, exec_arn), resource)
        want = {"MapIterationStarted": 3, "TaskScheduled": 3, "TaskSubmitted": 3,
                "TaskSucceeded": 3, "MapIterationSucceeded": 3}
        assert counts == want, f"{resource} parent history counts were {counts!r}, expected {want!r}"

        listed = _listed(ctx, sfn, ok_arn, len(ok_seen | ok_strays))
        by_arn = {e["executionArn"]: e["status"] for e in listed}
        assert set(by_arn) == ok_seen | ok_strays and all(
            by_arn[a] == "SUCCEEDED" for a in ok_seen
        ), (
            f"after the {resource} run the child lists {by_arn!r}, expected the "
            f"{len(ok_seen)} reported executions SUCCEEDED, plus {len(ok_strays)} started by "
            "runs the new role refused"
        )
        direct = sfn.describe_execution(executionArn=reports[0]["ExecutionArn"])
        assert (direct["status"], json.loads(direct["output"])) == (
            "SUCCEEDED", {"item": 1, "via": "child"}
        ), f"a direct read of the first child disagrees: {direct['status']!r} {direct.get('output')!r}"

    bad_seen: set = set()
    bad_strays: set = set()
    for parent_arn, parent_name, resource in runs:
        exec_arn, done, strays = _run_parent(
            ctx, sfn, parent_arn, parent_name, {"child": bad_arn, "items": [{"n": 9}]}
        )
        bad_strays |= strays
        assert (done["status"], done.get("error")) == ("FAILED", "States.TaskFailed"), (
            f"{resource} parent over a failing child ended {done['status']!r} "
            f"with {done.get('error')!r}"
        )
        cause = json.loads(done["cause"])
        fixed = {k: cause.get(k) for k in ("Error", "Cause", "Status", "StateMachineArn")}
        assert fixed == {"Error": "ItemRefused", "Cause": "child refused", "Status": "FAILED",
                         "StateMachineArn": bad_arn}, (
            f"{resource} failure cause does not describe the failed child: {fixed!r}"
        )
        bm = _EXEC_ARN.match(cause["ExecutionArn"])
        assert bm and bm.group(3) == bad_name, (
            f"cause ExecutionArn has an unexpected shape: {cause['ExecutionArn']!r}"
        )
        bad_seen.add(cause["ExecutionArn"])

        events = _history(sfn, exec_arn)
        counts = _event_counts(events, resource)
        want = {"MapIterationStarted": 1, "TaskScheduled": 1, "TaskSubmitted": 1,
                "TaskFailed": 1, "MapIterationFailed": 1}
        assert counts == want, f"{resource} failing history counts were {counts!r}, expected {want!r}"
        task_failed = [e["taskFailedEventDetails"] for e in events if e["type"] == "TaskFailed"]
        assert task_failed[0]["error"] == "States.TaskFailed", (
            f"{resource} iteration failed with {task_failed[0]['error']!r}"
        )
        types = [e["type"] for e in events]
        assert types[-1] == "ExecutionFailed" and types.count("MapStateFailed") == 1, (
            f"{resource} failing history does not fail the Map and then the execution: {types!r}"
        )

    listed = _listed(ctx, sfn, bad_arn, len(bad_seen | bad_strays))
    by_arn = {e["executionArn"]: e["status"] for e in listed}
    assert set(by_arn) == bad_seen | bad_strays and all(
        by_arn[a] == "FAILED" for a in bad_seen
    ), (
        f"the failing child lists {by_arn!r}, expected the two executions the causes name, "
        f"FAILED, plus {len(bad_strays)} started by runs the new role refused"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
