"""distributed-map-retrier-on-exceeded-failure-count-starts-a-map-run-per-attempt."""
from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distributed-map-retrier-on-exceeded-failure-count-starts-a-map-run-per-attempt"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_THRESHOLD = "States.ExceedToleratedFailureThreshold"
_RETRIES = 2
_INTERVAL_S = 6
_ITEMS = [{"sku": "a1", "ok": True}, {"sku": "b2", "ok": False}, {"sku": "c3", "ok": True}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _workflow(tolerated: int) -> dict:
    """A Distributed Map over ``$.items`` whose one ``ok: false`` item ends in a Fail state."""
    return {
        "StartAt": "Tally",
        "States": {
            "Tally": {
                "Type": "Map",
                "ItemsPath": "$.items",
                "Label": "Tally",
                "ToleratedFailureCount": tolerated,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "EXPRESS"},
                    "StartAt": "Inspect",
                    "States": {
                        "Inspect": {
                            "Type": "Choice",
                            "Choices": [
                                {"Variable": "$.ok", "BooleanEquals": False, "Next": "Reject"}
                            ],
                            "Default": "Accept",
                        },
                        "Reject": {"Type": "Fail", "Error": "Item.Rejected", "Cause": "ok was false"},
                        "Accept": {"Type": "Pass", "End": True},
                    },
                },
                "Retry": [
                    {
                        "ErrorEquals": [_THRESHOLD],
                        "IntervalSeconds": _INTERVAL_S,
                        "MaxAttempts": _RETRIES,
                        "BackoffRate": 1.0,
                    }
                ],
                "Catch": [
                    {"ErrorEquals": [_THRESHOLD], "ResultPath": "$.thresholdError", "Next": "GaveUp"}
                ],
                "ResultPath": "$.results",
                "End": True,
            },
            "GaveUp": {"Type": "Pass", "End": True},
        },
    }


def _make_role(ctx, iam, machine_names: list[str]) -> str:
    """A role Step Functions assumes, allowed to start and track only these machines' children."""
    name = ctx.unique_name("sim2real-sfn-maprun-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
             "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    base = f"arn:aws:states:{ctx.region}:{ctx.account}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["states:StartExecution"],
             "Resource": [f"{base}:stateMachine:{m}" for m in machine_names]},
            {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
             "Resource": [f"{base}:execution:{m}/*" for m in machine_names]
             + [f"{base}:execution:{m}:*" for m in machine_names]},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="map-children", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="map-children"), "NoSuchEntity"))
    return arn


def _delete_machine(sfn, arn: str) -> None:
    """Delete the machine and wait until it reads DELETING or gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(30):
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(1.0)
    raise AssertionError("state machine still ACTIVE 30 s after DeleteStateMachine")


def _create_machine(ctx, sfn, name: str, role_arn: str, tolerated: int) -> str:
    """CreateStateMachine, retrying only a fresh role's AccessDeniedException, at most 10 times."""
    for attempt in range(1, 11):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_workflow(tolerated)), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 10:
                raise
            time.sleep(min(2.0 * attempt, 10.0))
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: _delete_machine(sfn, a), "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("unreachable")


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _finish(ctx, sfn, arn: str) -> dict:
    """Poll DescribeExecution until the execution leaves RUNNING, within the check's budget."""
    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else max(30.0, min(240.0, left - 60.0)))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(2.0)


def _history(sfn, arn: str) -> list[dict]:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [e for page in pages for e in page["events"]]


def _map_runs(sfn, arn: str) -> list[dict]:
    pages = sfn.get_paginator("list_map_runs").paginate(executionArn=arn)
    runs = [r for page in pages for r in page["mapRuns"]]
    return [sfn.describe_map_run(mapRunArn=r["mapRunArn"]) for r in runs]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Retry naming States.ExceedToleratedFailureThreshold on a Distributed Map starts a new Map Run
    per attempt, MaxAttempts+1 runs spaced by IntervalSeconds before its Catch; at the tolerated
    count the one run succeeds and nothing is retried.
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    past_name = ctx.unique_name("sim2real-sfn-mr-past-")
    limit_name = ctx.unique_name("sim2real-sfn-mr-limit-")
    role_arn = _make_role(ctx, iam, [past_name, limit_name])
    time.sleep(10)  # fixed-wait: IAM role propagation exposes no condition to poll

    past_arn = _create_machine(ctx, sfn, past_name, role_arn, 0)
    limit_arn = _create_machine(ctx, sfn, limit_name, role_arn, 1)

    payload = json.dumps({"order": "o-17", "items": _ITEMS})
    executions = {}
    for label, machine in (("past", past_arn), ("limit", limit_arn)):
        ex = sfn.start_execution(stateMachineArn=machine, input=payload)["executionArn"]
        ctx.on_cleanup(_teardown(lambda a=ex: _stop_if_running(sfn, a), "ExecutionDoesNotExist"))
        executions[label] = ex
    with ThreadPoolExecutor(max_workers=2) as pool:
        done = dict(zip(executions, pool.map(lambda a: _finish(ctx, sfn, a), executions.values())))

    # One failed item over a tolerated count of 0: every attempt fails, then the Catch takes over.
    past = done["past"]
    assert past["status"] == "SUCCEEDED", (
        f"the Catch after the exhausted Retry should end the execution SUCCEEDED, got "
        f"{past['status']!r} error={past.get('error')!r} cause={past.get('cause')!r}"
    )
    out = json.loads(past["output"])
    caught = out.get("thresholdError")
    assert isinstance(caught, dict) and caught.get("Error") == _THRESHOLD, (
        f"the caught error should be {_THRESHOLD!r}, output was {out!r}"
    )
    assert "results" not in out and out["items"] == _ITEMS and out["order"] == "o-17", (
        f"the catcher should keep the input and add only thresholdError, output was {out!r}"
    )
    runs = _map_runs(sfn, past["executionArn"])
    assert len(runs) == 1 + _RETRIES, (
        f"MaxAttempts={_RETRIES} should give {1 + _RETRIES} Map Runs, ListMapRuns gave {len(runs)}"
    )
    for r in runs:
        counts = r["itemCounts"]
        assert (r["status"], r["toleratedFailureCount"], counts["failed"], counts["total"]) == (
            "FAILED", 0, 1, len(_ITEMS)), (
            f"each retried Map Run should be FAILED with toleratedFailureCount 0 and 1 of "
            f"{len(_ITEMS)} items failed, got status={r['status']!r} "
            f"toleratedFailureCount={r['toleratedFailureCount']!r} itemCounts={counts!r}"
        )
    events = _history(sfn, past["executionArn"])
    started = [e for e in events if e["type"] == "MapRunStarted"]
    failed = [e for e in events if e["type"] == "MapRunFailed"]
    assert (len(started), len(failed)) == (1 + _RETRIES, 1 + _RETRIES), (
        f"history should hold {1 + _RETRIES} MapRunStarted and MapRunFailed events, got "
        f"{len(started)} and {len(failed)}: {[e['type'] for e in events]!r}"
    )
    assert not [e for e in events if e["type"] == "MapRunSucceeded"], (
        f"no Map Run may succeed under a tolerated count of 0: {[e['type'] for e in events]!r}"
    )
    for before, after in zip(failed, started[1:]):
        gap = (after["timestamp"] - before["timestamp"]).total_seconds()
        # elapsed-bound: a retrier waits at least IntervalSeconds before the next attempt.
        assert gap >= _INTERVAL_S - 1, (
            f"a retry Map Run started {gap:.1f} s after the previous one failed; "
            f"IntervalSeconds is {_INTERVAL_S}"
        )

    # The same failed item at a tolerated count of 1: one run, succeeded, never retried.
    limit = done["limit"]
    assert limit["status"] == "SUCCEEDED", (
        f"one failure at ToleratedFailureCount=1 should succeed, got {limit['status']!r} "
        f"error={limit.get('error')!r}"
    )
    limit_out = json.loads(limit["output"])
    assert "thresholdError" not in limit_out, f"nothing should be caught at the limit: {limit_out!r}"
    limit_runs = _map_runs(sfn, limit["executionArn"])
    assert len(limit_runs) == 1, f"at the limit exactly one Map Run should start, got {len(limit_runs)}"
    lr = limit_runs[0]
    lc = lr["itemCounts"]
    assert (lr["status"], lr["toleratedFailureCount"], lc["failed"], lc["succeeded"], lc["total"]) == (
        "SUCCEEDED", 1, 1, len(_ITEMS) - 1, len(_ITEMS)), (
        f"the Map Run at the limit should be SUCCEEDED with 1 failed and {len(_ITEMS) - 1} "
        f"succeeded, got status={lr['status']!r} toleratedFailureCount="
        f"{lr['toleratedFailureCount']!r} itemCounts={lc!r}"
    )
    limit_types = [e["type"] for e in _history(sfn, limit["executionArn"])]
    assert (limit_types.count("MapRunStarted"), limit_types.count("MapRunSucceeded"),
            limit_types.count("MapRunFailed")) == (1, 1, 0), (
        f"the history at the limit should record one started and one succeeded Map Run: "
        f"{limit_types!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
