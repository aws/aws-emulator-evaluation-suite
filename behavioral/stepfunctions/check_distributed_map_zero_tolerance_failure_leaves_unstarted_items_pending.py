"""distributed-map-zero-tolerance-failure-leaves-unstarted-items-pending."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distributed-map-zero-tolerance-failure-leaves-unstarted-items-pending"
GROUP = "distributed_map"
SERVICES = ["stepfunctions"]

_TICKETS = [f"ticket-{n:02d}" for n in range(8)]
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


def _poll(read, done, what: str, budget_s: float):
    """Read until ``done(value)`` holds; raise with the last value once the budget is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _asl() -> dict:
    """Every child rejects its ticket; one child runs at a time; the tolerance is an input."""
    return {
        "StartAt": "Triage",
        "States": {
            "Triage": {
                "Type": "Map",
                "ItemsPath": "$.tickets",
                "MaxConcurrency": 1,
                "ToleratedFailurePercentagePath": "$.tolerance",
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                    "StartAt": "Refuse",
                    "States": {
                        "Refuse": {"Type": "Fail", "Error": "Ticket.Refused",
                                   "Cause": "every ticket is refused"},
                    },
                },
                "End": True,
            }
        },
    }


def _role(ctx, iam, sm_name: str) -> tuple[str, str]:
    """A role for starting, reading and stopping the child executions of one machine."""
    name = ctx.unique_name("sim2real-dmap-tol-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    states = f"arn:{arn.split(':')[1]}:states:{ctx.region}:{ctx.account}"
    statements = [
        {"Effect": "Allow", "Action": "states:StartExecution",
         "Resource": f"{states}:stateMachine:{sm_name}"},
        {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
         "Resource": f"{states}:execution:{sm_name}:*"},
    ]
    iam.put_role_policy(RoleName=name, PolicyName="map-children", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="map-children"), "NoSuchEntity"))
    # fixed-wait: IAM exposes no signal that a new role is assumable; the runs below still retry.
    time.sleep(10)
    return arn, f"{states}:stateMachine:{sm_name}"


def _drain(sfn, execution_arn: str) -> None:
    """Stop the execution if it is still running, then wait until its Map Runs have ended."""
    try:
        sfn.stop_execution(executionArn=execution_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ExecutionDoesNotExist":
            raise
    for item in sfn.list_map_runs(executionArn=execution_arn)["mapRuns"]:
        _poll(lambda a=item["mapRunArn"]: sfn.describe_map_run(mapRunArn=a)["status"],
              lambda s: s != "RUNNING", "the Map Run's end", 120)


def _launch(ctx, sfn, sm_arn: str, tolerance: int):
    """Run to the end, re-running only while the fresh role cannot yet be used."""
    for attempt in range(6):
        arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(
            {"tickets": _TICKETS, "tolerance": tolerance}))["executionArn"]
        ctx.on_cleanup(lambda a=arn: _drain(sfn, a))
        desc = _poll(lambda a=arn: sfn.describe_execution(executionArn=a),
                     lambda d: d["status"] != "RUNNING", "the execution's end", 240)
        cause = desc.get("cause") or ""
        if desc["status"] != "FAILED" or not ("assume" in cause or "authorized" in cause):
            break
        time.sleep(min(2 ** attempt, 10))
    runs = sfn.list_map_runs(executionArn=arn)["mapRuns"]
    assert len(runs) == 1, f"the execution listed {len(runs)} Map Runs, expected 1"
    map_run = _poll(lambda: sfn.describe_map_run(mapRunArn=runs[0]["mapRunArn"]),
                    lambda d: d["status"] != "RUNNING", "the Map Run's end", 60)
    return desc, map_run


def _counts(map_run: dict) -> dict:
    c = map_run["itemCounts"]
    return {k: c[k] for k in ("pending", "running", "succeeded", "failed", "aborted", "timedOut")}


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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """At zero tolerance the first failed child fails the Map Run with
    States.ExceedToleratedFailureThreshold and the never-started items stay Pending; at full
    tolerance the same input processes every item to Failed and the Map Run succeeds.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-examine-map-run.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    sm_name = ctx.unique_name("sim2real-dmap-tol-")
    role_arn, sm_arn = _role(ctx, iam, sm_name)
    for attempt in range(10):
        try:
            created = sfn.create_state_machine(
                name=sm_name, roleArn=role_arn, definition=json.dumps(_asl()),
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=created: _delete_machine(sfn, a))
    assert created == sm_arn, f"state machine ARN was {created!r}, expected {sm_arn!r}"

    # Positive control: every failure tolerated, so every item is processed.
    ok, ok_run = _launch(ctx, sfn, created, 100)
    assert (ok["status"], ok_run["status"]) == ("SUCCEEDED", "SUCCEEDED"), (
        f"at 100% tolerance the execution and Map Run ended {ok['status']!r} / "
        f"{ok_run['status']!r}: {ok.get('cause')!r}")
    want_ok = {"pending": 0, "running": 0, "succeeded": 0, "failed": len(_TICKETS), "aborted": 0,
               "timedOut": 0}
    assert _counts(ok_run) == want_ok, (
        f"at 100% tolerance item counts were {_counts(ok_run)!r}, expected {want_ok!r}")

    # The one change: no failure tolerated.
    bad, bad_run = _launch(ctx, sfn, created, 0)
    assert bad["status"] == "FAILED", f"at 0% tolerance the execution ended {bad['status']!r}"
    assert bad.get("error") == "States.ExceedToleratedFailureThreshold", (
        f"at 0% tolerance the execution failed with {bad.get('error')!r}")
    assert bad_run["status"] == "FAILED", f"at 0% tolerance the Map Run ended {bad_run['status']!r}"
    # How many children start before the threshold trips is not fixed; every item that never
    # got a child must still be counted Pending, and each started one Failed.
    pages = sfn.get_paginator("list_executions").paginate(mapRunArn=bad_run["mapRunArn"])
    children = [e["status"] for page in pages for e in page["executions"]]
    started = len(children)
    assert started >= 1 and set(children) == {"FAILED"}, (
        f"the failed Map Run listed child statuses {children!r}, expected only FAILED children")
    assert started < len(_TICKETS), (
        f"at 0% tolerance {started} of {len(_TICKETS)} items got a child, expected the run to "
        f"stop before every item started")
    assert _counts(bad_run)["pending"] >= 1, (
        f"at 0% tolerance item counts were {_counts(bad_run)!r}, expected at least one Pending")
    want_bad = {"pending": len(_TICKETS) - started, "running": 0, "succeeded": 0,
                "failed": started, "aborted": 0, "timedOut": 0}
    assert _counts(bad_run) == want_bad, (
        f"at 0% tolerance with {started} child(ren) listed, item counts were "
        f"{_counts(bad_run)!r}, expected {want_bad!r}")
    assert bad_run["itemCounts"]["total"] == ok_run["itemCounts"]["total"], (
        f"failed run counted total {bad_run['itemCounts']['total']!r} items, the tolerated run "
        f"{ok_run['itemCounts']['total']!r}")

    # A state machine whose executions ran a distributed Map deletes in the background; its role
    # stays until a read no longer finds it.
    _delete_machine(sfn, created, budget_s=240)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
